//! Phase 5 block production, bounded mempool, multi-branch Savanna fork tree + dual-policy QC
//! vote aggregation, and active BLS12-381 finalizer voting (`SavannaFinalityEngine<FileSafetyStore>`).
//!
//! Mirrors Spring (`e6a99f68b`):
//! - `libraries/chain/controller.cpp:673-699` (`get_qc_data` branch traversal)
//! - `libraries/chain/fork_database.cpp:68-75` (`by_best_branch_if_t` Savanna fork choice)
//! - `libraries/chain/qc.cpp:408-532` (`aggregating_qc_t` dual-policy BLS verification & aggregation)
//! - `libraries/chain/finalizer.cpp:8-192` (`decide_vote`, `maybe_update_fsi`, `SB-04` persist-before-vote)
//! - `plugins/producer_plugin/producer_plugin.cpp` (runtime options, pause/resume, slot scheduling)
//!
//! Zero `unsafe` code throughout.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use antelope_chain::{PreRecoveredTx, packed_transaction_sha256, verify_block_body_integrity};

use antelope_crypto::{
    BlsPublicKey, BlsSignature, FnDsa512SecretKey, FnDsa1024SecretKey, LmsSecretState,
    MlDsa65SecretKey, MlDsaSecretKey, savanna_weak_digest,
};
use antelope_finality::{
    AggregatingPqQc, AggregatingQc, BlockRef, BlsSecretKey, FileSafetyStore, FinalityCore,
    FinalityError, FinalizerSafetyInfo, FinalizerVoteSigner, PqFinalizerKeyId, PqFinalizerPolicy,
    PqLeafState, PqSafetyRecord, PqSafetyStore, PqVoteMessage, QcClaim, SafetyStore,
    SafetyStoreError, SavannaBlockHeaderState, SavannaFinalityEngine, VerifiedPqQcProof,
    VerifiedQcProof, VoteDecision, VoteIngestOutcome, VoteMessage as FinalityVoteMessage,
    decide_vote_for_core, pq_sign_vote_bls, pq_sign_vote_fndsa512, pq_sign_vote_fndsa1024,
    pq_sign_vote_mldsa, pq_sign_vote_mldsa65,
};
use antelope_primitives::{
    BlockExtension, BlockSlot, Checksum256, FcDecode, FcEncode, Name, PackedTransaction, PqQc,
    PqQcVoteSignature, Qc, SavannaValidState, SignedBlock, TimingSpec, WireBlsPublicKey,
    WireBlsSignature, WireFinalizerPublicKey,
};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::p2p::VoteMessage as WireVoteMessage;
use crate::priority_lane::{ActiveRules, PendingShape, TrxShape, effective_priorities};
use crate::vote_processor::{VoteTarget, VoteTargetRegistry};

/// Default maximum pending transactions held in [`PendingTrxPool`].
pub const DEFAULT_MAX_MEMPOOL_TRXS: usize = 4_096;

/// Default Spring `max-reversible-blocks` (`config::default_max_reversible_blocks`): local block
/// production pauses while `head - LIB` exceeds this many blocks. Validation is never capped.
pub const DEFAULT_MAX_REVERSIBLE_BLOCKS: u32 = 3_600;

/// Default maximum total packed bytes held in [`PendingTrxPool`] (32 MiB).
pub const DEFAULT_MAX_MEMPOOL_BYTES: usize = 32 * 1024 * 1024;

/// Maximum recently included transaction IDs remembered to suppress immediate re-gossip.
const RECENT_INCLUDED_CACHE_CAP: usize = 4_096;

/// High-water capacity threshold above which an idle `PendingTrxPool::by_id` becomes eligible to
/// shrink back toward [`MEMPOOL_SHRINK_STEADY_FLOOR`].
const MEMPOOL_SHRINK_HIGH_WATER: usize = 512;

/// Steady-state floor capacity retained when shrinking an oversized `PendingTrxPool::by_id`.
const MEMPOOL_SHRINK_STEADY_FLOOR: usize = 64;

/// Consecutive quiet drain/block ticks required after a burst before shrinking `by_id`.
/// Prevents per-block reallocation churn during sustained bursts or alternating burst/empty blocks.
const MEMPOOL_SHRINK_QUIET_TICKS: u32 = 16;

/// Maximum unknown block IDs buffered in the early-vote cache (bounds memory against floods).
const MAX_EARLY_VOTE_BLOCKS: usize = 256;

/// Maximum buffered early votes retained per unknown block ID.
const MAX_EARLY_VOTES_PER_BLOCK: usize = 64;

/// Maximum NON-canonical fork-tree nodes retained simultaneously (bounds memory against fork
/// floods). The canonical chain from the root (LIB) to the head is never counted (PRR-053): like
/// Spring's `fork_database`, it grows with the reversible depth during a finality stall.
const MAX_FORK_TREE_NODES: usize = 2_048;

/// Maximum total raw serialized block bytes held across NON-canonical fork-tree nodes (128 MiB).
const MAX_FORK_TREE_RAW_BYTES: usize = 128 * 1024 * 1024;

/// Anti-flood budget for the non-canonical part of [`SavannaForkTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct ForkTreeLimits {
    max_noncanonical_nodes: usize,
    max_noncanonical_raw_bytes: usize,
}

impl Default for ForkTreeLimits {
    fn default() -> Self {
        Self {
            max_noncanonical_nodes: MAX_FORK_TREE_NODES,
            max_noncanonical_raw_bytes: MAX_FORK_TREE_RAW_BYTES,
        }
    }
}

/// Current size of the reversible [`SavannaForkTree`], split into the canonical chain (root to
/// head, never capped) and the non-canonical branches (capped against fork floods).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct ForkTreeUsage {
    /// Nodes on the canonical chain from the root (LIB) to the head, root included.
    pub canonical_nodes: usize,
    /// Nodes on competing (non-canonical) branches.
    pub noncanonical_nodes: usize,
    /// Raw serialized block bytes held by non-canonical nodes.
    pub noncanonical_raw_bytes: usize,
    /// Non-canonical nodes evicted so far to make room for newer fork candidates.
    pub evicted_total: u64,
    /// Fork candidates rejected so far because the non-canonical budget was exhausted.
    pub rejected_total: u64,
}

/// Producer and active Savanna finalizer configuration passed to
/// [`crate::node_runtime::NodeRuntime::start_with_producer`].
#[derive(Clone)]
pub struct ProducerNodeConfig {
    pub bp: crate::bp_peering::BpOptions,
    pub bp_config_path: Option<std::path::PathBuf>,
    /// Optional topology telemetry for existing peer connections.
    pub topology: crate::config::TopologyConfig,
    /// Local scheduled producer account names this node is authorized to sign blocks for.
    pub producer_names: Vec<Name>,
    /// Spring-compatible `PUB=KEY:...` signature providers (ECDSA K1/R1 block keys and/or
    /// `PUB_BLS_=KEY:PVT_BLS_` finalizer keys).
    pub signature_providers: Vec<String>,
    /// Optional line-oriented signature provider file (`PUB=KEY:...`, `#` comments allowed) so
    /// secrets never appear in CLI argv or process listings.
    pub signature_provider_file: Option<PathBuf>,
    /// Optional explicit path to `safety.dat` (defaults to `<data_dir>/safety.dat`).
    pub safety_file: Option<PathBuf>,
    /// Allow non-durable `FileSafetyStore` without parent-directory `fsync` on platforms that do
    /// not support directory `fsync` (such as Windows dev/test runs). Default `false`.
    pub allow_non_durable_safety_store: bool,
    /// Explicitly enable `/v1/producer/{pause,resume,paused,get_runtime_options,
    /// update_runtime_options,schedule_protocol_feature_activations,get_whitelist_blacklist,
    /// set_whitelist_blacklist,get_greylist,add_greylist_accounts,remove_greylist_accounts}`
    /// over HTTP. Default `false`.
    pub enable_producer_api: bool,
    /// Explicitly allow `/v1/producer/*` and `/v1/ha/*` over non-loopback `http_listen` bindings
    /// and non-loopback peer sockets. Default `false` (fail-closed).
    pub allow_remote_producer_api: bool,
    /// Optional Bearer token required on all `/v1/producer/*` and `/v1/ha/*` requests.
    /// Redacted in `Debug` output and never logged.
    pub producer_api_token: Option<String>,
    /// Initial Spring-compatible local-policy actor/contract/action/key filter lists
    /// (applied only to speculative transaction admission and local block production).
    pub filter_lists: antelope_chain::TransactionFilterLists,
    /// Initial Spring-compatible local-policy resource greylist and `greylist_limit`
    /// (applied only to speculative transaction admission and local block production).
    pub resource_greylist: antelope_chain::ResourceGreylist,
    /// Initial Spring-compatible local-policy subjective CPU billing configuration
    /// (applied only to speculative transaction admission and local block production).
    pub subjective_billing: antelope_chain::SubjectiveBillingConfig,
    /// Start block production paused (can be resumed via `/v1/producer/resume` or handle).
    pub start_paused: bool,
    /// Allow block production even when the local chain head is stale or trailing peers
    /// (matching Spring `--enable-stale-production`). Default `false` so live producers never
    /// fork onto a stale head while catching up or lagging behind P2P peers.
    pub enable_stale_production: bool,
    /// Keep accepted signed non-dry-run speculative transaction writes in a single pending block
    /// session (`undo_depth == 1`) strictly inside an active local production window in default
    /// `read_mode = "head"` (never active in `read_mode = "irreversible"`). Default `false`.
    pub speculative_pending_writes: bool,
    /// Spawn the automatic wall-clock slot production loop when `producer_names` is non-empty.
    /// Set to `false` in deterministic tests that step slots explicitly via
    /// [`crate::node_runtime::NodeRuntimeHandle::produce_block_for_slot`].
    pub enable_production_loop: bool,
    /// When `true` (used by live `antelope-node run`), skip casting local BLS12-381 finalizer
    /// votes on historical blocks older than 15 s behind wall clock (e.g. during catch-up P2P
    /// sync after restart) while still fast-forwarding `safety.dat` via `maybe_update_fsi_from_qc`.
    /// Default `false` so deterministic synthetic-timestamp tests vote on every block.
    pub vote_only_when_live: bool,
    /// Maximum pending transactions retained in [`PendingTrxPool`].
    pub max_mempool_trxs: usize,
    /// Maximum total bytes retained in [`PendingTrxPool`].
    pub max_mempool_bytes: usize,
    /// Initial Spring-compatible producer runtime options.
    pub runtime_options: ProducerRuntimeOptions,
    /// Opt-in producer priority lane (`[producer.priority_lane]`); `None` produces in FIFO
    /// order.
    pub priority_lane: Option<crate::priority_lane::PriorityLaneConfig>,
    /// Optional Track P5 `[ha_mesh]` active/standby quorum failover & `safety.dat` replication config.
    pub ha_mesh: Option<crate::ha_mesh::HaMeshConfig>,
    /// Pause local block production (never validation) while `head - LIB` exceeds this many
    /// blocks, mirroring Spring `max-reversible-blocks` (`0` disables). Default `3600`.
    pub max_reversible_blocks: u32,
    /// When block production treats the block being built as full, as Spring's
    /// `max-block-cpu-usage-threshold-us` and `max-block-net-usage-threshold-bytes` do: once a
    /// transaction could not fit and the block has less CPU or NET left than its threshold, no
    /// further transaction is started in that block. Defaults to never (`0`, `0`) for
    /// embedders; `antelope-node run` resolves Spring's defaults (`5000` us, `1024` bytes).
    pub block_exhausted_thresholds: antelope_chain::BlockExhaustedThresholds,
    /// Wall clock read by every chain-writer time decision (production schedule, production
    /// gates, the production latch, drain and HA handoff windows). Defaults to the system clock;
    /// embedders and tests can inject a manual clock (PRR-043).
    pub wall_clock: WallClock,
    /// Spring `production-pause-vote-timeout-ms`: pause wall-clock production when no
    /// validated vote from the relevant finalizers arrived within this many milliseconds of a
    /// block received after the last vote (see [`ProductionPauseVoteTracker`]). `0` disables.
    /// Defaults to `0` for embedders; `antelope-node run` resolves Spring's default
    /// ([`DEFAULT_PRODUCTION_PAUSE_VOTE_TIMEOUT_MS`]).
    pub production_pause_vote_timeout_ms: u32,
    /// Serve `POST /v1/chain/get_accounts_by_authorizers` (Spring `enable-account-queries`).
    /// Default `false`: the route is then an unknown endpoint and is not advertised (PRR-044).
    pub enable_account_queries: bool,
    /// Per-call ABI (de)serialization deadline in milliseconds for the HTTP and Deep APIs
    /// (Spring `abi-serializer-max-time-ms`, default `15`, PRR-045).
    pub abi_serializer_max_time_ms: u64,
    /// Row-walk time limit of `get_table_rows` / `get_producers` in milliseconds (Spring
    /// `http-max-response-time-ms`, default `15`, `-1` = unlimited, PRR-045). On the chain
    /// writer it also limits `get_currency_balance` / `get_currency_stats` scans, never below
    /// 15 ms.
    pub http_max_response_time_ms: i64,
    /// Rows `get_currency_balance`, `get_currency_stats` and `get_accounts_by_authorizers` may
    /// scan in one request (`[http] max_scanned_rows`, default `100000`, PRR-045).
    pub http_max_scanned_rows: u64,
    /// Where HTTP chain reads come from (`[http] read_mode`, default `head`). `irreversible`
    /// serves them from finalized state off the chain writer (PRR-045 phase 2).
    pub http_read_mode: crate::read_view::HttpReadMode,
    /// Reads that may hold a pinned finalized snapshot at once in `irreversible` read mode
    /// (`[http] read_view_concurrency`, default `8`, `1..=31`).
    pub http_read_view_concurrency: u32,
    /// Optional HTTPS/3 listener that pushes Savanna headers to browser WebTransport clients.
    pub light_webtransport: Option<crate::light_webtransport::LightWebTransportConfig>,
    /// Additional browser origin allowed for light stream connections and discovery.
    pub light_stream_allowed_origin: Option<String>,

    /// Read-only transaction options (Spring `read-only-threads` and window options, PRR-012).
    /// Unset threads resolve to `3` on a non-producer node with the HTTP API, `0` otherwise.
    pub read_only_trx: crate::trx_time_limits::ReadOnlyTrxOptions,

    /// Transaction retry tracker configuration (`POST /v1/chain/send_transaction2` with
    /// `retry_trx = true`). Disabled by default (`max_storage_bytes == 0`).
    pub trx_retry: crate::trx_retry::TrxRetryConfig,

    /// Immutable startup chain HTTP route registry built for the resolved profile
    /// ([`crate::http_routes::ChainRouteRegistry::build`]). `None` serves core's built-in Spring
    /// routes. The runtime refuses a registry built for a different profile.
    pub http_route_registry: Option<std::sync::Arc<crate::http_routes::ChainRouteRegistry>>,

    /// Immutable startup snapshot section registry built for the resolved profile
    /// ([`crate::profile_registry::ProfileRegistry::snapshot_registry`]). `None` is permitted
    /// only for built-in Spring (using [`antelope_state::SnapshotSectionRegistry::spring`]);
    /// non-Spring profiles fail closed if omitted or mismatched.
    pub snapshot_registry: Option<std::sync::Arc<antelope_state::SnapshotSectionRegistry>>,
}

impl fmt::Debug for ProducerNodeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProducerNodeConfig")
            .field("producer_names", &self.producer_names)
            .field(
                "signature_providers",
                &format!("[REDACTED; {} entries]", self.signature_providers.len()),
            )
            .field("signature_provider_file", &self.signature_provider_file)
            .field("safety_file", &self.safety_file)
            .field(
                "allow_non_durable_safety_store",
                &self.allow_non_durable_safety_store,
            )
            .field("enable_producer_api", &self.enable_producer_api)
            .field("allow_remote_producer_api", &self.allow_remote_producer_api)
            .field(
                "producer_api_token",
                &self.producer_api_token.as_ref().map(|_| "<redacted>"),
            )
            .field("filter_lists", &self.filter_lists)
            .field("resource_greylist", &self.resource_greylist)
            .field("subjective_billing", &self.subjective_billing)
            .field("start_paused", &self.start_paused)
            .field("enable_stale_production", &self.enable_stale_production)
            .field(
                "speculative_pending_writes",
                &self.speculative_pending_writes,
            )
            .field("enable_production_loop", &self.enable_production_loop)
            .field("vote_only_when_live", &self.vote_only_when_live)
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("max_mempool_bytes", &self.max_mempool_bytes)
            .field("runtime_options", &self.runtime_options)
            .field("priority_lane", &self.priority_lane)
            .field("ha_mesh", &self.ha_mesh)
            .field("max_reversible_blocks", &self.max_reversible_blocks)
            .field(
                "block_exhausted_thresholds",
                &self.block_exhausted_thresholds,
            )
            .field("enable_account_queries", &self.enable_account_queries)
            .field(
                "abi_serializer_max_time_ms",
                &self.abi_serializer_max_time_ms,
            )
            .field("http_max_response_time_ms", &self.http_max_response_time_ms)
            .field("http_max_scanned_rows", &self.http_max_scanned_rows)
            .field("light_webtransport", &self.light_webtransport)
            .field("http_read_mode", &self.http_read_mode)
            .field(
                "http_read_view_concurrency",
                &self.http_read_view_concurrency,
            )
            .field("read_only_trx", &self.read_only_trx)
            .field("trx_retry", &self.trx_retry)
            .field(
                "production_pause_vote_timeout_ms",
                &self.production_pause_vote_timeout_ms,
            )
            .finish_non_exhaustive()
    }
}

impl Default for ProducerNodeConfig {
    fn default() -> Self {
        Self {
            bp: Default::default(),
            bp_config_path: None,
            topology: Default::default(),
            producer_names: Vec::new(),
            signature_providers: Vec::new(),
            signature_provider_file: None,
            safety_file: None,
            allow_non_durable_safety_store: false,
            enable_producer_api: false,
            allow_remote_producer_api: false,
            producer_api_token: None,
            filter_lists: antelope_chain::TransactionFilterLists::default(),
            resource_greylist: antelope_chain::ResourceGreylist::default(),
            subjective_billing: antelope_chain::SubjectiveBillingConfig::default(),
            start_paused: false,
            enable_stale_production: false,
            speculative_pending_writes: false,
            enable_production_loop: true,
            vote_only_when_live: false,
            max_mempool_trxs: DEFAULT_MAX_MEMPOOL_TRXS,
            max_mempool_bytes: DEFAULT_MAX_MEMPOOL_BYTES,
            runtime_options: ProducerRuntimeOptions::default(),
            priority_lane: None,
            ha_mesh: None,
            max_reversible_blocks: DEFAULT_MAX_REVERSIBLE_BLOCKS,
            block_exhausted_thresholds: antelope_chain::BlockExhaustedThresholds::default(),
            wall_clock: system_wall_clock(),
            production_pause_vote_timeout_ms: 0,
            enable_account_queries: false,
            abi_serializer_max_time_ms: crate::http_api::DEFAULT_ABI_SERIALIZER_MAX_TIME_MS,
            http_max_response_time_ms: crate::http_api::DEFAULT_HTTP_MAX_RESPONSE_TIME_MS,
            http_max_scanned_rows: crate::http_api::DEFAULT_HTTP_MAX_SCANNED_ROWS,
            light_webtransport: None,
            light_stream_allowed_origin: None,
            http_read_mode: crate::read_view::HttpReadMode::Head,
            http_read_view_concurrency: crate::read_view::DEFAULT_READ_VIEW_CONCURRENCY,
            read_only_trx: crate::trx_time_limits::ReadOnlyTrxOptions::default(),
            trx_retry: crate::trx_retry::TrxRetryConfig::default(),
            http_route_registry: None,
            snapshot_registry: None,
        }
    }
}

/// Spring-compatible producer runtime options exposed via `/v1/producer/get_runtime_options`
/// and updated via `/v1/producer/update_runtime_options` (strictly when `--enable-producer-api`
/// is enabled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerRuntimeOptions {
    /// Maximum subjective per-transaction execution time in milliseconds.
    pub max_transaction_time: i32,
    /// Maximum irreversible block age in seconds (`-1` = disabled).
    pub max_irreversible_block_age: i32,
    /// Spring `produce-block-offset-ms` (PRR-043): the last block of a round is released this
    /// many milliseconds before its timestamp, and every block of the round gets
    /// `block_interval - offset / blocks_per_round` of wall-clock production time. Must be in
    /// `[0, blocks_per_round * block_interval_ms)`.
    #[serde(default = "default_produce_block_offset_ms")]
    pub produce_block_offset_ms: u32,
    /// Deprecated (PRR-043): parsed and reported, no effect on production timing.
    pub produce_time_offset_us: i32,
    /// Deprecated (PRR-043): parsed and reported, no effect on production timing.
    pub last_block_time_offset_us: i32,
    /// Maximum scheduled transaction time per block in milliseconds.
    pub max_scheduled_transaction_time_per_block_ms: i32,
    /// Deprecated (PRR-043): parsed and reported (`1..=100`), no effect on production timing.
    pub cpu_effort_percent: u32,
    /// Deprecated (PRR-043): parsed and reported (`1..=100`), no effect on production timing.
    pub last_block_cpu_effort_percent: u32,
    /// Spring `subjective_cpu_leeway_us` (`>= 0`, default `31_000` us = 31 ms): extra CPU
    /// leeway allowed for speculative and produced transaction execution deadlines.
    #[serde(default = "default_subjective_cpu_leeway_us")]
    pub subjective_cpu_leeway_us: Option<i32>,
    /// Spring `greylist_limit` (`1..=1000`, default `1000` = no greylisting): caps the virtual
    /// block CPU/NET multiplier for accounts on `resource_greylist` during speculative admission
    /// and local block production.
    #[serde(default = "default_greylist_limit")]
    pub greylist_limit: u32,
}

const fn default_produce_block_offset_ms() -> u32 {
    DEFAULT_PRODUCE_BLOCK_OFFSET_MS
}

const fn default_subjective_cpu_leeway_us() -> Option<i32> {
    Some(antelope_chain::DEFAULT_SUBJECTIVE_CPU_LEEWAY_US)
}

/// Spring `config::maximum_elastic_resource_multiplier`, the controller's default
/// `greylist_limit`.
pub const SPRING_DEFAULT_GREYLIST_LIMIT: u32 = 1_000;

const fn default_greylist_limit() -> u32 {
    SPRING_DEFAULT_GREYLIST_LIMIT
}

impl Default for ProducerRuntimeOptions {
    fn default() -> Self {
        Self {
            max_transaction_time: crate::trx_time_limits::DEFAULT_MAX_TRANSACTION_TIME_MS,
            max_irreversible_block_age: -1,
            produce_block_offset_ms: DEFAULT_PRODUCE_BLOCK_OFFSET_MS,
            produce_time_offset_us: 0,
            last_block_time_offset_us: 0,
            max_scheduled_transaction_time_per_block_ms: 100,
            cpu_effort_percent: 80,
            last_block_cpu_effort_percent: 80,
            subjective_cpu_leeway_us: default_subjective_cpu_leeway_us(),
            greylist_limit: SPRING_DEFAULT_GREYLIST_LIMIT,
        }
    }
}

/// Partial update payload for `POST /v1/producer/update_runtime_options`. Besides this node's
/// own keys it accepts every key of Spring's `producer_plugin::runtime_options`; unknown keys
/// are still rejected.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProducerRuntimeOptionsUpdate {
    /// Updated `max_transaction_time` (ms).
    pub max_transaction_time: Option<i32>,
    /// Updated `max_irreversible_block_age` (sec).
    pub max_irreversible_block_age: Option<i32>,
    /// Updated Spring `produce_block_offset_ms` (negative values are rejected).
    pub produce_block_offset_ms: Option<i32>,
    /// Updated Spring `subjective_cpu_leeway_us` (`>= 0`, validated atomically).
    pub subjective_cpu_leeway_us: Option<i32>,
    /// Updated Spring `greylist_limit` (`1..=1000`, validated atomically).
    pub greylist_limit: Option<u32>,
    /// Deprecated `produce_time_offset_us` (stored, no effect; logs a warning).
    pub produce_time_offset_us: Option<i32>,
    /// Deprecated `last_block_time_offset_us` (stored, no effect; logs a warning).
    pub last_block_time_offset_us: Option<i32>,
    /// Updated `max_scheduled_transaction_time_per_block_ms`.
    pub max_scheduled_transaction_time_per_block_ms: Option<i32>,
    /// Deprecated `cpu_effort_percent` (`1..=100`; stored, no effect; logs a warning).
    pub cpu_effort_percent: Option<u32>,
    /// Deprecated `last_block_cpu_effort_percent` (`1..=100`; stored, no effect; logs a
    /// warning).
    pub last_block_cpu_effort_percent: Option<u32>,
}

impl ProducerRuntimeOptionsUpdate {
    /// Deprecated timing keys present in this update (PRR-043): stored and reported, but
    /// production follows `produce_block_offset_ms`.
    #[must_use]
    pub fn deprecated_keys(&self) -> Vec<&'static str> {
        [
            (
                "produce_time_offset_us",
                self.produce_time_offset_us.is_some(),
            ),
            (
                "last_block_time_offset_us",
                self.last_block_time_offset_us.is_some(),
            ),
            ("cpu_effort_percent", self.cpu_effort_percent.is_some()),
            (
                "last_block_cpu_effort_percent",
                self.last_block_cpu_effort_percent.is_some(),
            ),
        ]
        .into_iter()
        .filter_map(|(key, set)| set.then_some(key))
        .collect()
    }

    /// Spring runtime option keys present in this update that this node accepts but ignores.
    #[must_use]
    pub fn ignored_spring_keys(&self) -> Vec<&'static str> {
        Vec::new()
    }
}

impl ProducerRuntimeOptions {
    /// Applies the non-`None` fields of `update` atomically: either every field is valid and
    /// applied, or nothing changes. `produce_block_offset_ms` is validated against the chain
    /// `timing` (Spring `set_produce_block_offset`). Deprecated and ignored Spring keys log a
    /// warning.
    pub fn apply_update(
        &mut self,
        update: &ProducerRuntimeOptionsUpdate,
        timing: &TimingSpec,
    ) -> Result<()> {
        let mut next = self.clone();
        if let Some(v) = update.max_transaction_time {
            // Spring: a negative value means unlimited; 0 would fail every transaction
            // (PRR-012).
            crate::trx_time_limits::validate_max_transaction_time_ms(v)
                .map_err(|e| anyhow::anyhow!(e))?;
            next.max_transaction_time = v;
        }
        if let Some(v) = update.max_irreversible_block_age {
            next.max_irreversible_block_age = v;
        }
        if let Some(v) = update.produce_block_offset_ms {
            let offset_ms = u32::try_from(v)
                .map_err(|_| anyhow::anyhow!("produce_block_offset_ms {v} must be >= 0"))?;
            produce_block_cpu_effort_us(timing, offset_ms)?;
            next.produce_block_offset_ms = offset_ms;
        }
        if let Some(v) = update.produce_time_offset_us {
            next.produce_time_offset_us = v;
        }
        if let Some(v) = update.last_block_time_offset_us {
            next.last_block_time_offset_us = v;
        }
        if let Some(v) = update.max_scheduled_transaction_time_per_block_ms {
            anyhow::ensure!(
                v >= 0,
                "max_scheduled_transaction_time_per_block_ms must be >= 0"
            );
            next.max_scheduled_transaction_time_per_block_ms = v;
        }
        if let Some(v) = update.cpu_effort_percent {
            anyhow::ensure!(
                (1..=100).contains(&v),
                "cpu_effort_percent must be in 1..=100"
            );
            next.cpu_effort_percent = v;
        }
        if let Some(v) = update.last_block_cpu_effort_percent {
            anyhow::ensure!(
                (1..=100).contains(&v),
                "last_block_cpu_effort_percent must be in 1..=100"
            );
            next.last_block_cpu_effort_percent = v;
        }
        if let Some(v) = update.subjective_cpu_leeway_us {
            antelope_chain::validate_subjective_cpu_leeway_us(v).map_err(|e| anyhow::anyhow!(e))?;
            next.subjective_cpu_leeway_us = Some(v);
        }
        if let Some(v) = update.greylist_limit {
            antelope_chain::validate_greylist_limit(v).map_err(|e| anyhow::anyhow!(e))?;
            next.greylist_limit = v;
        }
        *self = next;
        let deprecated = update.deprecated_keys();
        if !deprecated.is_empty() {
            tracing::warn!(
                keys = ?deprecated,
                "PROD   update_runtime_options: {} no longer affect block production timing; use produce_block_offset_ms",
                deprecated.join(", ")
            );
        }
        let ignored = update.ignored_spring_keys();
        if !ignored.is_empty() {
            tracing::warn!(
                keys = ?ignored,
                "PROD   update_runtime_options: {} accepted for Spring compatibility but not supported by this node; ignored",
                ignored.join(", ")
            );
        }
        Ok(())
    }
}

/// Converts a wire P2P [`WireVoteMessage`] into an `antelope_finality` [`FinalityVoteMessage`].
#[must_use]
pub fn wire_vote_to_finality(vote: &WireVoteMessage) -> FinalityVoteMessage {
    FinalityVoteMessage {
        block_id: vote.block_id,
        strong: vote.strong,
        finalizer_key: BlsPublicKey::from(vote.finalizer_key),
        sig: BlsSignature::from(vote.sig),
    }
}

/// Converts an `antelope_finality` [`FinalityVoteMessage`] into a wire P2P [`WireVoteMessage`].
#[must_use]
pub fn finality_vote_to_wire(vote: &FinalityVoteMessage) -> WireVoteMessage {
    WireVoteMessage {
        block_id: vote.block_id,
        strong: vote.strong,
        finalizer_key: WireBlsPublicKey::from(vote.finalizer_key),
        sig: WireBlsSignature::from(vote.sig),
    }
}

/// Extracts an embedded [`Qc`] from a [`SignedBlock`]'s `QuorumCertificate` block extension, if any.
#[must_use]
pub fn extract_qc_from_signed_block(block: &SignedBlock) -> Option<Qc> {
    for ext in &block.block_extensions {
        if let Ok(BlockExtension::QuorumCertificate(qc_ext)) = BlockExtension::from_extension(ext) {
            return Some(qc_ext.qc);
        }
    }
    None
}

/// Extracts an optional Post-Quantum Savanna [`PqQc`] (`BlockExtension::PqQuorumCertificate`,
/// ID `4`) from a signed block.
#[must_use]
pub fn extract_pq_qc_from_signed_block(block: &SignedBlock) -> Option<PqQc> {
    for ext in &block.block_extensions {
        if let Ok(BlockExtension::PqQuorumCertificate(pq_ext)) = BlockExtension::from_extension(ext)
        {
            return Some(pq_ext.qc);
        }
    }
    None
}

// ============================================================================
// Bounded Deduplicated Mempool (`PendingTrxPool`)
// ============================================================================

/// One FIFO candidate transaction returned by [`PendingTrxPool::snapshot_rebuild_candidates`].
#[derive(Debug, Clone)]
pub struct PendingRebuildCandidate {
    /// Strictly monotonic arrival sequence in [`PendingTrxPool`].
    pub received_seq: u64,
    /// Transaction identifier.
    pub trx_id: Checksum256,
    /// Wire-packed transaction.
    pub packed: PackedTransaction,
    /// Cached off-thread signature pre-recovery hint, if any.
    pub pre_recovered: Option<PreRecoveredTx>,
    /// Originating subjective billing lane (`Api` vs `P2p`).
    pub lane: antelope_chain::SubjectiveBillingLane,
}

#[derive(Debug, Clone)]
struct QueuedTrx {
    expiration_sec: u32,
    received_seq: u64,
    byte_len: usize,
    packed: PackedTransaction,
    pre_recovered: Option<PreRecoveredTx>,
    lane: antelope_chain::SubjectiveBillingLane,
    /// What the priority lane rules match on, kept only while the pool tracks shapes.
    shape: Option<TrxShape>,
    /// The priority lane stopped it in an earlier block: it stays FIFO.
    lane_stopped: bool,
}

/// Candidates for one block produced with a priority lane
/// ([`PendingTrxPool::snapshot_candidates_with_priority_lane`]).
#[derive(Debug)]
pub struct LaneCandidates {
    /// The lane candidates, then the FIFO candidates.
    pub candidates: BlockCandidates,
    /// Number of leading lane candidates.
    pub lane_len: usize,
    /// Arrival sequence of each candidate.
    pub arrival: Vec<u64>,
}

/// Candidates for one block: wire transactions, their cached pre-recovery hints, and the
/// subjective billing lane of each.
pub type BlockCandidates = (
    Vec<PackedTransaction>,
    Vec<PreRecoveredTx>,
    Vec<antelope_chain::SubjectiveBillingLane>,
);

/// Bounded, deduplicated, expiration-pruned transaction mempool feeding block production.
#[derive(Debug)]
pub struct PendingTrxPool {
    max_transactions: usize,
    max_total_bytes: usize,
    next_seq: u64,
    total_bytes: usize,
    by_id: HashMap<Checksum256, QueuedTrx>,
    recent_included: HashSet<Checksum256>,
    recent_included_order: VecDeque<Checksum256>,
    /// Time of the last prune of expired transactions. Pruning again at that time finds
    /// nothing and is skipped: insertion prunes first, at its own time, and only queues a
    /// transaction that expires later than that.
    pruned_at_sec: Option<u32>,
    /// Monotonic counter incremented whenever any transaction leaves `by_id` via expiry,
    /// permanent eviction, or block inclusion. Callers holding an open speculative pending block
    /// compare against this epoch so an evicted or expired predecessor can never leave stale
    /// writes applied.
    eviction_epoch: u64,
    /// Consecutive quiet block/drain ticks observed while `by_id` capacity exceeded
    /// [`MEMPOOL_SHRINK_HIGH_WATER`] and occupancy stayed empty or far below capacity.
    quiet_shrink_ticks: u32,
    /// Record each new transaction's [`TrxShape`] for the producer priority lane.
    track_trx_shapes: bool,
    #[cfg(test)]
    by_id_shrink_count: usize,
}

impl Default for PendingTrxPool {
    fn default() -> Self {
        Self::new(DEFAULT_MAX_MEMPOOL_TRXS, DEFAULT_MAX_MEMPOOL_BYTES)
    }
}

impl PendingTrxPool {
    /// Creates a [`PendingTrxPool`] bounded by `max_transactions` and `max_total_bytes`.
    #[must_use]
    pub fn new(max_transactions: usize, max_total_bytes: usize) -> Self {
        Self {
            max_transactions: max_transactions.max(1),
            max_total_bytes: max_total_bytes.max(1024),
            next_seq: 1,
            total_bytes: 0,
            by_id: HashMap::new(),
            recent_included: HashSet::new(),
            recent_included_order: VecDeque::new(),
            pruned_at_sec: None,
            eviction_epoch: 0,
            quiet_shrink_ticks: 0,
            track_trx_shapes: false,
            #[cfg(test)]
            by_id_shrink_count: 0,
        }
    }

    /// Records the [`TrxShape`] of every queued transaction, those already queued included, for
    /// [`Self::snapshot_candidates_with_priority_lane`]. A transaction without a shape stays
    /// FIFO and does not hold its accounts' later transactions back, so none may lack one.
    pub fn track_trx_shapes(&mut self) {
        self.track_trx_shapes = true;
        for queued in self.by_id.values_mut() {
            if queued.shape.is_some() {
                continue;
            }
            queued.shape = match &queued.pre_recovered {
                Some(pre) => Some(TrxShape::of(pre.transaction())),
                None => queued
                    .packed
                    .unpack_transaction()
                    .ok()
                    .map(|trx| TrxShape::of(&trx)),
            };
        }
    }

    /// Monotonic epoch incremented whenever any transaction is removed from the pool (expiry,
    /// eviction, or block inclusion).
    #[must_use]
    pub const fn eviction_epoch(&self) -> u64 {
        self.eviction_epoch
    }

    /// Returns the number of queued pending transactions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.by_id.len()
    }

    /// Returns `true` iff no pending transactions are queued.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_id.is_empty()
    }

    /// Returns the total serialized byte footprint currently held in the mempool.
    #[must_use]
    pub const fn total_bytes(&self) -> usize {
        self.total_bytes
    }

    /// Returns the allocated bucket capacity of the internal `by_id` mempool map.
    #[must_use]
    pub fn by_id_capacity(&self) -> usize {
        self.by_id.capacity()
    }

    /// Returns a conservative allocated byte estimate for the internal `by_id` hash table.
    #[must_use]
    pub fn by_id_allocated_bytes(&self) -> usize {
        self.by_id
            .capacity()
            .saturating_mul(std::mem::size_of::<Checksum256>() + std::mem::size_of::<QueuedTrx>())
    }

    /// Returns `true` iff `trx_id` is already queued in the mempool or was recently included in a
    /// canonical block (cheap pre-filter before running speculative WASM execution).
    #[must_use]
    pub fn contains_or_recent(&self, trx_id: &Checksum256) -> bool {
        self.by_id.contains_key(trx_id) || self.recent_included.contains(trx_id)
    }

    /// Whether a transaction that is not in the pool would be refused for lack of room: the
    /// pool holds as many transactions as it may, or `packed` does not fit its byte budget.
    /// A caller that executes a transaction before inserting it asks this first, so that it
    /// does not execute one the pool cannot take.
    ///
    /// Expired transactions are pruned as on insertion, but only when the pool looks full,
    /// since pruning can only make room.
    pub fn lacks_room_for(&mut self, packed: &PackedTransaction, now_sec: u32) -> bool {
        self.lacks_room_for_tracking_expiry(packed, now_sec).0
    }

    /// Variant of [`Self::lacks_room_for`] that also reports how many expired transactions were
    /// pruned while checking capacity, so callers maintaining a speculative pending block can
    /// rebuild pending state if a predecessor expired.
    pub fn lacks_room_for_tracking_expiry(
        &mut self,
        packed: &PackedTransaction,
        now_sec: u32,
    ) -> (bool, usize) {
        let byte_len = Self::queued_byte_len(packed);
        if !self.is_full_for(byte_len) {
            return (false, 0);
        }
        let expired = self.prune_expired(now_sec);
        (self.is_full_for(byte_len), expired)
    }

    fn is_full_for(&self, byte_len: usize) -> bool {
        self.by_id.len() >= self.max_transactions
            || self.total_bytes.saturating_add(byte_len) > self.max_total_bytes
    }

    /// Bytes a queued transaction counts for in the pool's byte budget.
    fn queued_byte_len(packed: &PackedTransaction) -> usize {
        packed
            .to_fc_bytes()
            .map(|b| b.len())
            .unwrap_or(packed.packed_trx.len() + packed.packed_context_free_data.len())
    }

    /// Inserts a validated [`PackedTransaction`] into the mempool.
    ///
    /// Returns:
    /// - `Ok(Some(trx_id))` if newly queued,
    /// - `Ok(None)` if already queued or recently included in a block (deduplicated),
    /// - `Err(_)` if unpacking fails, the transaction is already expired at `now_sec`, or pool
    ///   capacity/byte limits would be exceeded.
    pub fn insert(
        &mut self,
        packed: PackedTransaction,
        now_sec: u32,
    ) -> Result<Option<Checksum256>> {
        self.insert_with_pre_recovered(packed, None, now_sec)
    }

    /// Inserts a validated [`PackedTransaction`] into the mempool alongside an optional off-thread
    /// [`PreRecoveredTx`] hint so block production can pass cached recovered keys straight into
    /// `produce_block_with_pre_recovered` without re-running ECDSA recovery.
    ///
    /// Fail-closed: if `pre_recovered` does not match `packed_transaction_sha256(&packed)`, the
    /// hint is discarded and `packed` is unpacked synchronously.
    pub fn insert_with_pre_recovered(
        &mut self,
        packed: PackedTransaction,
        pre_recovered: Option<PreRecoveredTx>,
        now_sec: u32,
    ) -> Result<Option<Checksum256>> {
        self.insert_with_pre_recovered_and_lane(
            packed,
            pre_recovered,
            antelope_chain::SubjectiveBillingLane::Api,
            now_sec,
        )
    }

    /// Inserts a validated [`PackedTransaction`] into the mempool alongside an optional off-thread
    /// [`PreRecoveredTx`] hint and its originating [`antelope_chain::SubjectiveBillingLane`] (`Api`
    /// vs `P2p`) so block production enforces the exact Spring lane exemption (`api_trx` vs
    /// `!api_trx`).
    pub fn insert_with_pre_recovered_and_lane(
        &mut self,
        packed: PackedTransaction,
        pre_recovered: Option<PreRecoveredTx>,
        lane: antelope_chain::SubjectiveBillingLane,
        now_sec: u32,
    ) -> Result<Option<Checksum256>> {
        self.prune_expired(now_sec);

        let validated_pre = pre_recovered.filter(|pre| {
            packed_transaction_sha256(&packed).is_ok_and(|digest| digest == pre.packed_trx_sha256())
        });
        let shape_of = |trx: &antelope_primitives::Transaction| {
            self.track_trx_shapes.then(|| TrxShape::of(trx))
        };
        let (trx_id, expiration_sec, shape) = if let Some(ref pre) = validated_pre {
            let trx = pre.transaction();
            (pre.tx_id(), trx.header.expiration, shape_of(trx))
        } else {
            let trx = packed
                .unpack_transaction()
                .map_err(|e| anyhow::anyhow!("unpack_transaction failed: {e}"))?;
            let trx_id = trx
                .id()
                .map_err(|e| anyhow::anyhow!("compute transaction id failed: {e}"))?;
            (trx_id, trx.header.expiration, shape_of(&trx))
        };
        if expiration_sec <= now_sec {
            bail!("transaction {trx_id} expired (exp={expiration_sec} <= now={now_sec})");
        }
        if self.by_id.contains_key(&trx_id) || self.recent_included.contains(&trx_id) {
            return Ok(None);
        }

        let byte_len = Self::queued_byte_len(&packed);
        if self.by_id.len() >= self.max_transactions {
            bail!(
                "mempool transaction limit ({}) reached",
                self.max_transactions
            );
        }
        if self.total_bytes.saturating_add(byte_len) > self.max_total_bytes {
            bail!(
                "mempool byte budget ({} bytes) reached",
                self.max_total_bytes
            );
        }

        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        self.total_bytes = self.total_bytes.saturating_add(byte_len);
        self.by_id.insert(
            trx_id,
            QueuedTrx {
                expiration_sec,
                received_seq: seq,
                byte_len,
                packed,
                pre_recovered: validated_pre,
                lane,
                shape,
                lane_stopped: false,
            },
        );
        if self.by_id.len() > MEMPOOL_SHRINK_STEADY_FLOOR
            || self.by_id.len().saturating_mul(8) > self.by_id.capacity()
        {
            self.quiet_shrink_ticks = 0;
        }
        Ok(Some(trx_id))
    }

    /// Prunes all transactions with `expiration_sec <= now_sec`, returning the removed count.
    pub fn prune_expired(&mut self, now_sec: u32) -> usize {
        if self.pruned_at_sec == Some(now_sec) {
            return 0;
        }
        self.pruned_at_sec = Some(now_sec);
        let mut removed = 0usize;
        self.by_id.retain(|_, q| {
            if q.expiration_sec <= now_sec {
                self.total_bytes = self.total_bytes.saturating_sub(q.byte_len);
                removed += 1;
                false
            } else {
                true
            }
        });
        if removed > 0 {
            self.eviction_epoch = self.eviction_epoch.saturating_add(1);
        }
        removed
    }

    /// Returns up to `max_count` unexpired candidate transactions ordered deterministically by
    /// arrival sequence (FIFO).
    pub fn snapshot_candidates(
        &mut self,
        max_count: usize,
        now_sec: u32,
    ) -> Vec<PackedTransaction> {
        self.prune_expired(now_sec);
        let mut items: Vec<&QueuedTrx> = self.by_id.values().collect();
        items.sort_by_key(|q| q.received_seq);
        items
            .into_iter()
            .take(max_count)
            .map(|q| q.packed.clone())
            .collect()
    }

    /// Returns up to `max_count` unexpired candidate transactions ordered deterministically by
    /// arrival sequence (FIFO) together with all cached off-thread [`PreRecoveredTx`] hints for
    /// those candidates.
    pub fn snapshot_candidates_with_pre_recovered(
        &mut self,
        max_count: usize,
        now_sec: u32,
    ) -> (Vec<PackedTransaction>, Vec<PreRecoveredTx>) {
        let (packed_out, pre_out, _) =
            self.snapshot_candidates_with_pre_recovered_and_lanes(max_count, now_sec);
        (packed_out, pre_out)
    }

    /// Returns up to `max_count` unexpired candidate transactions ordered deterministically by
    /// arrival sequence (FIFO) together with all cached off-thread [`PreRecoveredTx`] hints and
    /// each candidate's originating [`antelope_chain::SubjectiveBillingLane`].
    pub fn snapshot_candidates_with_pre_recovered_and_lanes(
        &mut self,
        max_count: usize,
        now_sec: u32,
    ) -> BlockCandidates {
        self.prune_expired(now_sec);
        let mut items: Vec<&QueuedTrx> = self.by_id.values().collect();
        items.sort_by_key(|q| q.received_seq);
        collect_block_candidates(items.into_iter().take(max_count))
    }

    /// [`Self::snapshot_candidates_with_pre_recovered_and_lanes`] for a producer with a priority
    /// lane. The lane is up to `max_lane` transactions `rules` lift, highest effective priority
    /// first and in arrival order within one priority. FIFO is up to `max_fifo` of the other
    /// transactions, in arrival order, so a lifted backlog never crowds FIFO out of the block.
    /// See [`crate::priority_lane::effective_priorities`] for the per-account order and cap.
    pub fn snapshot_candidates_with_priority_lane(
        &mut self,
        max_lane: usize,
        max_fifo: usize,
        now_sec: u32,
        rules: &ActiveRules,
        max_trxs_per_account: u32,
    ) -> LaneCandidates {
        self.prune_expired(now_sec);
        let mut items: Vec<&QueuedTrx> = self.by_id.values().collect();
        items.sort_by_key(|q| q.received_seq);
        let priorities = if rules.is_empty() {
            vec![0; items.len()]
        } else {
            effective_priorities(
                items.iter().map(|q| PendingShape {
                    shape: q.shape.as_ref(),
                    may_lift: !q.lane_stopped,
                }),
                rules,
                max_trxs_per_account,
            )
        };
        let mut lifted: Vec<(u64, usize)> = priorities
            .iter()
            .enumerate()
            .filter(|&(_, &priority)| priority > 0)
            .map(|(idx, &priority)| (priority, idx))
            .collect();
        // Stable: arrival order is kept within one priority.
        lifted.sort_by_key(|&(priority, _)| Reverse(priority));
        lifted.truncate(max_lane);
        let mut in_lane = vec![false; items.len()];
        for &(_, idx) in &lifted {
            in_lane[idx] = true;
        }
        let order: Vec<usize> = lifted
            .iter()
            .map(|&(_, idx)| idx)
            .chain((0..items.len()).filter(|&idx| !in_lane[idx]).take(max_fifo))
            .collect();
        LaneCandidates {
            candidates: collect_block_candidates(order.iter().map(|&idx| items[idx])),
            lane_len: lifted.len(),
            arrival: order.iter().map(|&idx| items[idx].received_seq).collect(),
        }
    }

    /// The priority lane stopped these transactions in a block: they stay FIFO from now on.
    pub fn mark_lane_stopped(&mut self, trx_ids: &[Checksum256]) {
        for trx_id in trx_ids {
            if let Some(queued) = self.by_id.get_mut(trx_id) {
                queued.lane_stopped = true;
            }
        }
    }

    /// Returns up to `max_count` unexpired candidate transactions ordered deterministically by
    /// arrival sequence (FIFO) together with their transaction IDs, optional cached off-thread
    /// [`PreRecoveredTx`] hints, originating [`antelope_chain::SubjectiveBillingLane`], and the
    /// number of expired transactions pruned during this call.
    #[allow(clippy::type_complexity)]
    pub fn snapshot_candidates_with_ids_pre_recovered_and_lanes(
        &mut self,
        max_count: usize,
        now_sec: u32,
    ) -> (
        Vec<(
            Checksum256,
            PackedTransaction,
            Option<PreRecoveredTx>,
            antelope_chain::SubjectiveBillingLane,
        )>,
        usize,
    ) {
        let expired = self.prune_expired(now_sec);
        let mut items: Vec<(&Checksum256, &QueuedTrx)> = self.by_id.iter().collect();
        items.sort_by_key(|(_, q)| q.received_seq);
        let out = items
            .into_iter()
            .take(max_count)
            .map(|(&id, q)| (id, q.packed.clone(), q.pre_recovered.clone(), q.lane))
            .collect();
        (out, expired)
    }

    /// Returns up to `max_count` unexpired FIFO candidates with `received_seq > after_seq` and
    /// `received_seq <= max_seq` (when `max_seq` is `Some`), together with:
    /// - `has_more`: `true` iff at least one additional matching candidate exists after the slice,
    /// - `effective_end_seq`: highest `received_seq` among all matching candidates (`0` if none),
    /// - `expired`: number of expired transactions pruned during this call.
    ///
    /// Used by bounded speculative pending-block rebuild passes to advance across the pool without
    /// starving candidates beyond a single pass slice or replaying transactions inserted between
    /// passes.
    pub fn snapshot_rebuild_candidates(
        &mut self,
        after_seq: u64,
        max_seq: Option<u64>,
        max_count: usize,
        now_sec: u32,
    ) -> (Vec<PendingRebuildCandidate>, bool, u64, usize) {
        let expired = self.prune_expired(now_sec);
        let mut items: Vec<(&Checksum256, &QueuedTrx)> = self
            .by_id
            .iter()
            .filter(|(_, q)| {
                q.received_seq > after_seq && max_seq.is_none_or(|end| q.received_seq <= end)
            })
            .collect();
        items.sort_by_key(|(_, q)| q.received_seq);
        let effective_end_seq = items.last().map_or(0, |(_, q)| q.received_seq);
        let has_more = items.len() > max_count;
        let out = items
            .into_iter()
            .take(max_count)
            .map(|(&trx_id, q)| PendingRebuildCandidate {
                received_seq: q.received_seq,
                trx_id,
                packed: q.packed.clone(),
                pre_recovered: q.pre_recovered.clone(),
                lane: q.lane,
            })
            .collect();
        (out, has_more, effective_end_seq, expired)
    }

    /// Removes `trx_ids` that were included in a committed block and remembers them in the bounded
    /// deduplication ring so re-gossiped duplicates are dropped cleanly.
    pub fn mark_included(&mut self, trx_ids: &[Checksum256]) {
        let mut removed = false;
        for &id in trx_ids {
            if let Some(q) = self.by_id.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(q.byte_len);
                removed = true;
            }
            if self.recent_included.insert(id) {
                self.recent_included_order.push_back(id);
                while self.recent_included_order.len() > RECENT_INCLUDED_CACHE_CAP {
                    if let Some(old) = self.recent_included_order.pop_front() {
                        self.recent_included.remove(&old);
                    }
                }
            }
        }
        if removed {
            self.eviction_epoch = self.eviction_epoch.saturating_add(1);
        }
        if trx_ids.is_empty() {
            self.maybe_shrink_by_id();
        } else if trx_ids.len() > MEMPOOL_SHRINK_STEADY_FLOOR
            || self.by_id.len().saturating_mul(8) > self.by_id.capacity()
        {
            self.quiet_shrink_ticks = 0;
        }
    }

    /// Shrinks an oversized `by_id` hash table back toward [`MEMPOOL_SHRINK_STEADY_FLOOR`] only
    /// after [`MEMPOOL_SHRINK_QUIET_TICKS`] consecutive empty-block `mark_included(&[])` ticks
    /// where occupancy remained empty or far below capacity (`len * 8 <= capacity`), avoiding
    /// per-block reallocation churn.
    fn maybe_shrink_by_id(&mut self) {
        let cap = self.by_id.capacity();
        let len = self.by_id.len();
        if cap <= MEMPOOL_SHRINK_HIGH_WATER || len.saturating_mul(8) > cap {
            self.quiet_shrink_ticks = 0;
            return;
        }
        self.quiet_shrink_ticks = self.quiet_shrink_ticks.saturating_add(1);
        if self.quiet_shrink_ticks >= MEMPOOL_SHRINK_QUIET_TICKS {
            let target = len.saturating_mul(2).max(MEMPOOL_SHRINK_STEADY_FLOOR);
            self.by_id.shrink_to(target);
            self.quiet_shrink_ticks = 0;
            #[cfg(test)]
            {
                self.by_id_shrink_count += 1;
            }
        }
    }

    /// Removes permanently rejected transactions (invalid signature, WASM trap, expired, etc.),
    /// returning the count actually removed from the pool.
    pub fn evict_permanent(&mut self, trx_ids: &[Checksum256]) -> usize {
        let mut removed = 0usize;
        for &id in trx_ids {
            if let Some(q) = self.by_id.remove(&id) {
                self.total_bytes = self.total_bytes.saturating_sub(q.byte_len);
                removed += 1;
            }
        }
        if removed > 0 {
            self.eviction_epoch = self.eviction_epoch.saturating_add(1);
        }
        removed
    }

    /// Re-inserts transactions from popped reversible blocks during a fork switch so user
    /// transactions on an abandoned branch can be included on the winning branch.
    pub fn reinsert_from_popped_block(&mut self, raw_signed_block: &[u8], now_sec: u32) {
        let Ok(block) = SignedBlock::from_fc_bytes(raw_signed_block) else {
            return;
        };
        for receipt in block.transactions {
            if let antelope_primitives::TransactionReceiptTrx::Packed(packed) = receipt.trx {
                if let Ok(trx) = packed.unpack_transaction()
                    && let Ok(id) = trx.id()
                {
                    self.recent_included.remove(&id);
                }
                let _ = self.insert(*packed, now_sec);
            }
        }
    }
}

fn collect_block_candidates<'a>(
    items: impl ExactSizeIterator<Item = &'a QueuedTrx>,
) -> BlockCandidates {
    let mut packed_out = Vec::with_capacity(items.len());
    let mut pre_out = Vec::new();
    let mut lanes_out = Vec::with_capacity(items.len());
    for q in items {
        packed_out.push(q.packed.clone());
        lanes_out.push(q.lane);
        if let Some(ref pre) = q.pre_recovered {
            pre_out.push(pre.clone());
        }
    }
    (packed_out, pre_out, lanes_out)
}

// ============================================================================
// Multi-Branch Reversible Savanna Fork Tree + Per-Block Dual-Policy Aggregators
// ============================================================================

/// Outcome of ingesting a gossiped or local BLS12-381 vote into [`SavannaForkTree`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ForkVoteOutcome {
    /// Vote passed BLS12-381 verification on a known reversible block and was newly aggregated.
    Accepted {
        /// Height of the voted block.
        block_num: u32,
        /// `true` iff this vote caused active (+ optional pending) quorum to be met.
        quorum_newly_met: bool,
        /// `true` iff this vote caused strong quorum to be met.
        strong_newly_met: bool,
    },
    /// Finalizer already voted on this block (do NOT re-gossip).
    Duplicate,
    /// Block ID is not yet known; vote buffered in bounded early-vote pool (do NOT re-gossip yet).
    Buffered,
    /// Finalizer key is not in active or pending policy (do NOT gossip).
    UnknownFinalizer,
    /// BLS12-381 signature verification failed (do NOT gossip).
    InvalidSignature,
}

/// Classification of how [`SavannaForkTree::matching_verified_qc_proof_with_kind`]
/// verified an incoming [`Qc`] without executing a full BLS12-381 pairing check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QcProofMatchKind {
    /// Fast Path 1 (`~0.01 us`): exact match with locally formed or cached verified best QC.
    Exact,
    /// Fast Path 2 (`~18 us`): pure in-memory BLS12-381 G2 subset summation over individually
    /// verified votes already cached in [`AggregatingQc`].
    SubsetVotes,
}

/// Outcome of inserting an off-head reversible block into [`SavannaForkTree`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BranchInsertOutcome {
    /// Block was already tracked in the fork tree.
    Duplicate,
    /// Block was inserted on a non-head fork branch that does NOT beat the current head (or was
    /// locked out by `SB-05` strong-QC finality safety).
    AddedNonHead {
        /// Inserted block height.
        block_num: u32,
        /// `true` iff `SB-05` strong-QC lockout prevented switching to this branch.
        locked_out_by_sb05: bool,
    },
    /// Competing branch beats current canonical head under Spring Savanna fork choice
    /// `(latest_qc_block_timestamp, timestamp, block_id)` and is NOT locked out by `SB-05`.
    SwitchRequired {
        /// Exact number of reversible blocks to pop from current head back to common ancestor.
        pop_count: usize,
        /// Ordered raw `SignedBlock` bytes along the new winning branch from common ancestor
        /// (exclusive) up to the new head (inclusive).
        apply_branch: Vec<Vec<u8>>,
        /// Common ancestor block ID.
        common_ancestor_id: Checksum256,
        /// Target new head block ID.
        new_head_id: Checksum256,
    },
}

#[derive(Clone)]
struct ForkNode {
    block_num: u32,
    previous_id: Checksum256,
    header_state: SavannaBlockHeaderState,
    valid_state: Option<SavannaValidState>,
    aggregating_qc: AggregatingQc,
    raw_signed_block: Option<Vec<u8>>,
    validated: bool,
    /// `true` iff this node is on the canonical chain from the root to `canonical_head_id`.
    canonical: bool,
}

impl ForkNode {
    fn raw_len(&self) -> usize {
        self.raw_signed_block.as_ref().map_or(0, Vec::len)
    }
}

/// Multi-branch reversible Savanna fork tree managing per-block [`AggregatingQc`] instances,
/// `get_qc_data` ancestor traversal (`controller.cpp:673-699`), exact Spring Savanna fork choice
/// (`fork_database.cpp:68-75`), and clean-room `SB-05` branch lockout.
///
/// Only the non-canonical branches count against the anti-flood budget: the canonical chain from
/// the root (LIB) to the head is the chain the node follows and must never be capped (PRR-053).
pub struct SavannaForkTree {
    root_block_num: u32,
    root_block_id: Checksum256,
    canonical_head_id: Checksum256,
    nodes: HashMap<Checksum256, ForkNode>,
    noncanonical_nodes: usize,
    noncanonical_raw_bytes: usize,
    evicted_total: u64,
    rejected_total: u64,
    limits: ForkTreeLimits,
    early_votes: HashMap<Checksum256, Vec<FinalityVoteMessage>>,
    early_vote_order: VecDeque<Checksum256>,
    /// Every node is published here for off-writer peer vote verification (PRR-046).
    vote_targets: Option<Arc<VoteTargetRegistry>>,
}

impl SavannaForkTree {
    /// Initializes a [`SavannaForkTree`] rooted at the bootstrap snapshot head.
    pub fn new_from_root(
        header_state: SavannaBlockHeaderState,
        valid_state: SavannaValidState,
    ) -> Result<Self> {
        Self::new_from_root_with_limits(header_state, valid_state, ForkTreeLimits::default())
    }

    fn new_from_root_with_limits(
        header_state: SavannaBlockHeaderState,
        valid_state: SavannaValidState,
        limits: ForkTreeLimits,
    ) -> Result<Self> {
        let block_id = header_state.block_id();
        let block_num = header_state.block_num();
        let prev_id = header_state.header().previous;
        let agg = AggregatingQc::new(
            header_state.strong_digest(),
            Arc::new(header_state.active_finalizer_policy().clone()),
            header_state
                .pending_finalizer_policy()
                .map(|(_, p)| Arc::new(p.clone())),
        )
        .context("failed initializing root AggregatingQc")?;
        let mut nodes = HashMap::new();
        nodes.insert(
            block_id,
            ForkNode {
                block_num,
                previous_id: prev_id,
                header_state,
                valid_state: Some(valid_state),
                aggregating_qc: agg,
                raw_signed_block: None,
                validated: true,
                canonical: true,
            },
        );
        Ok(Self {
            root_block_num: block_num,
            root_block_id: block_id,
            canonical_head_id: block_id,
            nodes,
            noncanonical_nodes: 0,
            noncanonical_raw_bytes: 0,
            evicted_total: 0,
            rejected_total: 0,
            limits,
            early_votes: HashMap::new(),
            early_vote_order: VecDeque::new(),
            vote_targets: None,
        })
    }

    /// Publishes every node, now and from now on, to `registry` so peer votes can be verified
    /// off the chain writer (PRR-046).
    pub(crate) fn attach_vote_targets(&mut self, registry: Arc<VoteTargetRegistry>) {
        self.vote_targets = Some(registry);
        let ids: Vec<Checksum256> = self.nodes.keys().copied().collect();
        for id in ids {
            self.publish_vote_target(&id);
        }
    }

    fn publish_vote_target(&self, block_id: &Checksum256) {
        let (Some(registry), Some(node)) = (self.vote_targets.as_ref(), self.nodes.get(block_id))
        else {
            return;
        };
        let hs = &node.header_state;
        let strong_digest = node.aggregating_qc.strong_digest();
        let _ = registry.publish(*block_id, || {
            VoteTarget::new(
                node.block_num,
                strong_digest,
                registry.share_policy(hs.active_finalizer_policy()),
                hs.pending_finalizer_policy()
                    .map(|(_, p)| registry.share_policy(p)),
            )
        });
    }

    /// Returns the currently tracked canonical head block ID.
    #[must_use]
    pub const fn canonical_head_id(&self) -> Checksum256 {
        self.canonical_head_id
    }

    /// Updates the canonical head pointer after a successful fork switch or pop.
    pub fn set_canonical_head_id(&mut self, id: Checksum256) {
        if self.nodes.contains_key(&id) {
            self.retarget_canonical(id);
        }
    }

    /// Returns the canonical / non-canonical split of the tree and the anti-flood counters.
    #[must_use]
    pub fn usage(&self) -> ForkTreeUsage {
        ForkTreeUsage {
            canonical_nodes: self.nodes.len().saturating_sub(self.noncanonical_nodes),
            noncanonical_nodes: self.noncanonical_nodes,
            noncanonical_raw_bytes: self.noncanonical_raw_bytes,
            evicted_total: self.evicted_total,
            rejected_total: self.rejected_total,
        }
    }

    /// Returns the raw `SignedBlock` bytes stored for `block_id`, if any (the root has none).
    #[must_use]
    pub fn raw_signed_block(&self, block_id: &Checksum256) -> Option<&[u8]> {
        self.nodes
            .get(block_id)
            .and_then(|n| n.raw_signed_block.as_deref())
    }

    /// Moves the canonical head to `new_head` and re-marks which nodes are canonical: the new
    /// head's ancestry down to the first node that already was canonical (the fork point) becomes
    /// canonical, and the old head's ancestry above that fork point stops being canonical.
    fn retarget_canonical(&mut self, new_head: Checksum256) {
        let old_head = self.canonical_head_id;
        let root_id = self.root_block_id;
        let mut fork_point = None;
        let mut cur = new_head;
        while let Some(node) = self.nodes.get_mut(&cur) {
            if node.canonical {
                fork_point = Some(cur);
                break;
            }
            node.canonical = true;
            self.noncanonical_nodes = self.noncanonical_nodes.saturating_sub(1);
            self.noncanonical_raw_bytes =
                self.noncanonical_raw_bytes.saturating_sub(node.raw_len());
            if cur == root_id {
                fork_point = Some(cur);
                break;
            }
            cur = node.previous_id;
        }
        let mut cur = old_head;
        while Some(cur) != fork_point && cur != root_id {
            let Some(node) = self.nodes.get_mut(&cur) else {
                break;
            };
            if !node.canonical {
                break;
            }
            node.canonical = false;
            self.noncanonical_nodes = self.noncanonical_nodes.saturating_add(1);
            self.noncanonical_raw_bytes =
                self.noncanonical_raw_bytes.saturating_add(node.raw_len());
            cur = node.previous_id;
        }
        self.canonical_head_id = new_head;
    }

    /// Removes `id` from the tree, keeping the non-canonical accounting exact.
    fn remove_node(&mut self, id: &Checksum256) -> Option<ForkNode> {
        let removed = self.nodes.remove(id)?;
        if let Some(registry) = &self.vote_targets {
            registry.remove(id);
        }
        if !removed.canonical {
            self.noncanonical_nodes = self.noncanonical_nodes.saturating_sub(1);
            self.noncanonical_raw_bytes = self
                .noncanonical_raw_bytes
                .saturating_sub(removed.raw_len());
        }
        Some(removed)
    }

    /// `true` iff one more non-canonical node of `extra_bytes` fits the anti-flood budget.
    const fn noncanonical_budget_fits(&self, extra_bytes: usize) -> bool {
        self.noncanonical_nodes < self.limits.max_noncanonical_nodes
            && self.noncanonical_raw_bytes.saturating_add(extra_bytes)
                <= self.limits.max_noncanonical_raw_bytes
    }

    /// Makes room in the non-canonical budget for a validated candidate with timestamp
    /// `candidate_slot` (parent `parent_id`, `extra_bytes` raw bytes) by evicting competing
    /// non-canonical leaves with a strictly older timestamp, oldest first. The canonical chain
    /// and the candidate's own ancestry are never evicted, and same-slot siblings (equivocation
    /// floods) never displace each other. Returns `false` when the budget still cannot fit.
    fn make_noncanonical_room(
        &mut self,
        candidate_slot: BlockSlot,
        parent_id: &Checksum256,
        extra_bytes: usize,
    ) -> bool {
        if self.noncanonical_budget_fits(extra_bytes) {
            return true;
        }
        // The candidate's non-canonical ancestry (up to the canonical fork point) must stay.
        let mut protected: HashSet<Checksum256> = HashSet::new();
        let mut cur = *parent_id;
        while let Some(node) = self.nodes.get(&cur) {
            if node.canonical {
                break;
            }
            protected.insert(cur);
            cur = node.previous_id;
        }
        let mut child_count: HashMap<Checksum256, usize> = HashMap::new();
        for node in self.nodes.values() {
            *child_count.entry(node.previous_id).or_default() += 1;
        }
        let eligible =
            |id: &Checksum256, node: &ForkNode, child_count: &HashMap<Checksum256, usize>| {
                !node.canonical
                    && node.header_state.timestamp() < candidate_slot
                    && !protected.contains(id)
                    && child_count.get(id).copied().unwrap_or(0) == 0
            };
        let mut leaves: BinaryHeap<Reverse<(BlockSlot, Checksum256)>> = self
            .nodes
            .iter()
            .filter(|(id, node)| eligible(id, node, &child_count))
            .map(|(id, node)| Reverse((node.header_state.timestamp(), *id)))
            .collect();
        while !self.noncanonical_budget_fits(extra_bytes) {
            let Some(Reverse((_, leaf_id))) = leaves.pop() else {
                return false;
            };
            let Some(removed) = self.remove_node(&leaf_id) else {
                continue;
            };
            self.evicted_total = self.evicted_total.saturating_add(1);
            let parent = removed.previous_id;
            if let Some(count) = child_count.get_mut(&parent) {
                *count = count.saturating_sub(1);
            }
            if let Some(parent_node) = self.nodes.get(&parent)
                && eligible(&parent, parent_node, &child_count)
            {
                leaves.push(Reverse((parent_node.header_state.timestamp(), parent)));
            }
        }
        true
    }

    /// Returns `true` iff `block_id` is currently tracked in the reversible tree.
    #[must_use]
    pub fn contains(&self, block_id: &Checksum256) -> bool {
        self.nodes.contains_key(block_id)
    }

    /// Returns the number of reversible nodes currently tracked (including root).
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.nodes.len()
    }

    /// Returns the stored [`SavannaBlockHeaderState`] for `block_id`, if present.
    #[must_use]
    pub fn header_state(&self, block_id: &Checksum256) -> Option<&SavannaBlockHeaderState> {
        self.nodes.get(block_id).map(|n| &n.header_state)
    }

    /// Looks up the block on `branch_head_id`'s ancestry at exact height `target_block_num`.
    #[must_use]
    pub fn find_ancestor_by_num(
        &self,
        branch_head_id: &Checksum256,
        target_block_num: u32,
    ) -> Option<&SavannaBlockHeaderState> {
        let mut cur = *branch_head_id;
        while let Some(node) = self.nodes.get(&cur) {
            if node.block_num == target_block_num {
                return Some(&node.header_state);
            }
            if node.block_num < target_block_num || cur == self.root_block_id {
                break;
            }
            cur = node.previous_id;
        }
        None
    }

    /// Records a fully validated & applied block (either produced locally or applied on the
    /// canonical branch), installs any embedded verified `received_qc` on its target ancestor,
    /// drains any buffered early votes for `block_id`, and returns newly accepted buffered votes
    /// safe for P2P relay.
    pub fn record_applied_block(
        &mut self,
        header_state: SavannaBlockHeaderState,
        valid_state: SavannaValidState,
        raw_signed_block: Vec<u8>,
        received_qc: Option<&Qc>,
    ) -> Result<Vec<FinalityVoteMessage>> {
        self.record_applied_block_with_qc_proof(
            header_state,
            valid_state,
            raw_signed_block,
            received_qc,
            None,
        )
    }

    /// Same as [`Self::record_applied_block`], additionally installing a matching
    /// [`VerifiedQcProof`] on the target ancestor when available so subsequent
    /// [`Self::best_qc_for_parent_with_proof`] lookups reuse the verified proof without running
    /// redundant BLS12-381 pairings.
    pub fn record_applied_block_with_qc_proof(
        &mut self,
        header_state: SavannaBlockHeaderState,
        valid_state: SavannaValidState,
        raw_signed_block: Vec<u8>,
        received_qc: Option<&Qc>,
        received_qc_proof: Option<&VerifiedQcProof>,
    ) -> Result<Vec<FinalityVoteMessage>> {
        let block_id = header_state.block_id();
        let block_num = header_state.block_num();
        let prev_id = header_state.header().previous;

        if let Some(qc) = received_qc {
            self.record_received_qc_on_branch(&prev_id, qc, received_qc_proof);
        }

        let new_raw_len = raw_signed_block.len();
        if let Some(existing) = self.nodes.get_mut(&block_id) {
            if !existing.canonical {
                self.noncanonical_raw_bytes = self
                    .noncanonical_raw_bytes
                    .saturating_sub(existing.raw_len())
                    .saturating_add(new_raw_len);
            }
            existing.header_state = header_state;
            existing.valid_state = Some(valid_state);
            existing.raw_signed_block = Some(raw_signed_block);
            existing.validated = true;
        } else {
            let agg = AggregatingQc::new(
                header_state.strong_digest(),
                Arc::new(header_state.active_finalizer_policy().clone()),
                header_state
                    .pending_finalizer_policy()
                    .map(|(_, p)| Arc::new(p.clone())),
            )
            .context("failed initializing AggregatingQc for applied block")?;
            // Inserted as non-canonical, then `retarget_canonical` moves it (and any branch it
            // completes) onto the canonical chain, which is never counted against the budget.
            self.noncanonical_nodes = self.noncanonical_nodes.saturating_add(1);
            self.noncanonical_raw_bytes = self.noncanonical_raw_bytes.saturating_add(new_raw_len);
            self.nodes.insert(
                block_id,
                ForkNode {
                    block_num,
                    previous_id: prev_id,
                    header_state,
                    valid_state: Some(valid_state),
                    aggregating_qc: agg,
                    raw_signed_block: Some(raw_signed_block),
                    validated: true,
                    canonical: false,
                },
            );
        }

        self.retarget_canonical(block_id);
        self.publish_vote_target(&block_id);
        let newly_accepted = self.drain_early_votes(&block_id);
        Ok(newly_accepted)
    }

    /// Validates body integrity (`transaction_mroot`, wallet-key rejection), header, producer
    /// signatures, and BLS QC of a block linking to any known ancestor in the reversible tree,
    /// inserts it, and reports whether an atomic fork switch is required (`SB-05` lockout).
    pub fn insert_fork_candidate(
        &mut self,
        raw_signed_block: Vec<u8>,
        timing: &TimingSpec,
    ) -> Result<(BranchInsertOutcome, Vec<FinalityVoteMessage>)> {
        self.insert_fork_candidate_checked(raw_signed_block, timing, |_, _, _| Ok(()))
    }

    /// Same as [`Self::insert_fork_candidate`], also running protocol-feature header validation
    /// (`controller.cpp:4278-4304`) strictly BEFORE caching the candidate in the fork tree.
    pub fn insert_fork_candidate_checked<F>(
        &mut self,
        raw_signed_block: Vec<u8>,
        timing: &TimingSpec,
        validate_features: F,
    ) -> Result<(BranchInsertOutcome, Vec<FinalityVoteMessage>)>
    where
        F: FnMut(BlockSlot, &BTreeSet<Checksum256>, &[Checksum256]) -> Result<(), String>,
    {
        let block = SignedBlock::from_fc_bytes(&raw_signed_block)
            .map_err(|e| anyhow::anyhow!("decode fork candidate SignedBlock: {e}"))?;
        self.insert_parsed_fork_candidate(raw_signed_block, &block, timing, validate_features)
    }

    /// Same as [`Self::insert_fork_candidate_checked`], for a block the caller already decoded
    /// from `raw_signed_block`, so the chain writer does not decode a peer's block twice.
    pub(crate) fn insert_parsed_fork_candidate<F>(
        &mut self,
        raw_signed_block: Vec<u8>,
        block: &SignedBlock,
        timing: &TimingSpec,
        validate_features: F,
    ) -> Result<(BranchInsertOutcome, Vec<FinalityVoteMessage>)>
    where
        F: FnMut(BlockSlot, &BTreeSet<Checksum256>, &[Checksum256]) -> Result<(), String>,
    {
        let block_id = block
            .signed_header
            .header
            .block_id()
            .map_err(|e| anyhow::anyhow!("compute fork candidate block_id: {e}"))?;
        let prev_id = block.signed_header.header.previous;

        // The producer signature is checked before the body is hashed (PRR-047). A block on a
        // side branch reaches the chain writer without the header pre-check the P2P gate runs
        // on blocks extending the head, and anyone can name a public fork-tree block as its
        // parent. Hashing first would let an unsigned block of maximum size cost the writer a
        // merkle root over its whole body; this costs one key recovery. The full header
        // validation below checks the signature again, so this only rejects earlier.
        if let Some(parent) = self.nodes.get(&prev_id) {
            crate::block_gate::precheck_header_against_parent(
                &parent.header_state,
                &block.signed_header,
                &block_id,
                timing,
            )
            .map_err(|e| anyhow::anyhow!("fork candidate header validation failed: {e}"))?;
        }

        // Verify body integrity (`transaction_mroot` + wallet-key ban) strictly BEFORE caching so
        // an attacker cannot poison `nodes[block_id]` with a corrupted body under a valid header
        // (`controller.cpp:4278-4292`).
        verify_block_body_integrity(block)
            .map_err(|e| anyhow::anyhow!("fork candidate body integrity failed: {e}"))?;

        if self.nodes.contains_key(&block_id) {
            return Ok((BranchInsertOutcome::Duplicate, Vec::new()));
        }

        if raw_signed_block.len() > self.limits.max_noncanonical_raw_bytes {
            self.rejected_total = self.rejected_total.saturating_add(1);
            bail!(
                "fork candidate #{} ({} bytes) exceeds the whole non-canonical fork tree byte budget ({} bytes)",
                block.block_num(),
                raw_signed_block.len(),
                self.limits.max_noncanonical_raw_bytes
            );
        }

        let parent_hs = self
            .nodes
            .get(&prev_id)
            .map(|n| n.header_state.clone())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "unlinkable block #{} ({block_id}): parent {prev_id} not in fork tree",
                    block.block_num()
                )
            })?;

        let received_qc = extract_qc_from_signed_block(block);
        let qc_proof = received_qc
            .as_ref()
            .and_then(|qc| self.matching_verified_qc_proof(&prev_id, qc));
        let applied = parent_hs
            .apply_block_header_with_feature_validator_and_verified_qc(
                &block.signed_header,
                &block.block_extensions,
                timing,
                qc_proof.as_ref(),
                validate_features,
            )
            .map_err(|e| anyhow::anyhow!("fork candidate header validation failed: {e}"))?;

        // Anti-flood budget: only non-canonical branches count (PRR-053). Older competing
        // branches are evicted first; the candidate is rejected only if that is not enough.
        if !self.make_noncanonical_room(
            block.signed_header.header.timestamp,
            &prev_id,
            raw_signed_block.len(),
        ) {
            self.rejected_total = self.rejected_total.saturating_add(1);
            // A local capacity limit, not proof the candidate is invalid (PRR-051).
            return Err(crate::node_runtime::LocalApplyError(format!(
                "non-canonical fork tree budget reached ({} of {} blocks, {} of {} bytes); rejecting fork candidate #{} ({block_id})",
                self.noncanonical_nodes,
                self.limits.max_noncanonical_nodes,
                self.noncanonical_raw_bytes,
                self.limits.max_noncanonical_raw_bytes,
                applied.block_num
            ))
            .into());
        }

        if let Some(qc) = received_qc.as_ref() {
            self.record_received_qc_on_branch(&prev_id, qc, qc_proof.as_ref());
        }

        let agg = AggregatingQc::new(
            applied.strong_digest,
            Arc::new(applied.state.active_finalizer_policy().clone()),
            applied
                .state
                .pending_finalizer_policy()
                .map(|(_, p)| Arc::new(p.clone())),
        )
        .context("failed initializing AggregatingQc for fork candidate")?;

        let block_num = applied.block_num;
        self.noncanonical_nodes = self.noncanonical_nodes.saturating_add(1);
        self.noncanonical_raw_bytes = self
            .noncanonical_raw_bytes
            .saturating_add(raw_signed_block.len());
        self.nodes.insert(
            block_id,
            ForkNode {
                block_num,
                previous_id: prev_id,
                header_state: applied.state,
                valid_state: None,
                aggregating_qc: agg,
                raw_signed_block: Some(raw_signed_block),
                validated: false,
                canonical: false,
            },
        );
        self.publish_vote_target(&block_id);
        let drained = self.drain_early_votes(&block_id);

        let current_head_hs = self
            .nodes
            .get(&self.canonical_head_id)
            .map(|n| &n.header_state)
            .expect("canonical head must exist in fork tree");
        let candidate_hs = &self
            .nodes
            .get(&block_id)
            .expect("just inserted candidate")
            .header_state;

        // Clean-room SB-05 check: if current head has a strong QC locking out candidate's branch,
        // NEVER switch onto the locked-out fork!
        if current_head_hs
            .core()
            .locks_out_branch_of_head(&block_id, candidate_hs.core())
        {
            return Ok((
                BranchInsertOutcome::AddedNonHead {
                    block_num,
                    locked_out_by_sb05: true,
                },
                drained,
            ));
        }

        if !candidate_hs.is_better_fork_than(current_head_hs) {
            return Ok((
                BranchInsertOutcome::AddedNonHead {
                    block_num,
                    locked_out_by_sb05: false,
                },
                drained,
            ));
        }

        let (pop_count, apply_branch, common_ancestor_id) =
            self.compute_branch_switch(self.canonical_head_id, block_id)?;
        Ok((
            BranchInsertOutcome::SwitchRequired {
                pop_count,
                apply_branch,
                common_ancestor_id,
                new_head_id: block_id,
            },
            drained,
        ))
    }

    /// Re-plans a fork switch to the tracked block `target` against the current canonical head,
    /// for a switch that was deferred while this node produced its round (PRR-043). Re-checks the
    /// `SB-05` lockout and Savanna fork choice, because blocks produced since may now win.
    /// Returns `None` when `target` is gone, already canonical, locked out or no longer better.
    pub fn plan_switch_to(&self, target: &Checksum256) -> Result<Option<BranchInsertOutcome>> {
        let Some(target_node) = self.nodes.get(target) else {
            return Ok(None);
        };
        if target_node.canonical {
            return Ok(None);
        }
        let current_head_hs = &self
            .nodes
            .get(&self.canonical_head_id)
            .context("canonical head must exist in fork tree")?
            .header_state;
        let target_hs = &target_node.header_state;
        if current_head_hs
            .core()
            .locks_out_branch_of_head(target, target_hs.core())
            || !target_hs.is_better_fork_than(current_head_hs)
        {
            return Ok(None);
        }
        let (pop_count, apply_branch, common_ancestor_id) =
            self.compute_branch_switch(self.canonical_head_id, *target)?;
        Ok(Some(BranchInsertOutcome::SwitchRequired {
            pop_count,
            apply_branch,
            common_ancestor_id,
            new_head_id: *target,
        }))
    }

    /// Spring `controller::is_head_descendant_of_pending_lib`, for the last final block claimed
    /// by `candidate_id`'s branch: `true` when `head_id` descends from it (or it is at or below
    /// the fork tree root). `false` when it cannot be resolved, so an unknown case never defers a
    /// fork switch.
    #[must_use]
    pub fn head_descends_from_final_block_of(
        &self,
        head_id: &Checksum256,
        candidate_id: &Checksum256,
    ) -> bool {
        let Some(candidate) = self.nodes.get(candidate_id) else {
            return false;
        };
        let final_num = candidate.header_state.last_final_block_num();
        if final_num <= self.root_block_num {
            return true;
        }
        let Some(final_id) = self
            .find_ancestor_by_num(candidate_id, final_num)
            .map(SavannaBlockHeaderState::block_id)
        else {
            return false;
        };
        self.find_ancestor_by_num(head_id, final_num)
            .is_some_and(|hs| hs.block_id() == final_id)
    }

    /// Removes an invalid candidate block (and any descendants) if full transaction execution
    /// fails during a fork switch attempt.
    pub fn remove_branch(&mut self, block_id: &Checksum256) {
        // Never remove the root or any canonical block (that would orphan the canonical head).
        if *block_id == self.root_block_id
            || *block_id == self.canonical_head_id
            || self.nodes.get(block_id).is_some_and(|n| n.canonical)
        {
            return;
        }
        let mut to_remove = vec![*block_id];
        let mut idx = 0;
        while idx < to_remove.len() {
            let parent = to_remove[idx];
            idx += 1;
            for (id, node) in &self.nodes {
                if node.previous_id == parent && !to_remove.contains(id) {
                    to_remove.push(*id);
                }
            }
        }
        for id in to_remove {
            let _ = self.remove_node(&id);
        }
    }

    /// Computes `(pop_count, ordered_raw_blocks_to_apply, common_ancestor_id)` to switch from
    /// `from_head_id` to `to_head_id`.
    fn compute_branch_switch(
        &self,
        from_head_id: Checksum256,
        to_head_id: Checksum256,
    ) -> Result<(usize, Vec<Vec<u8>>, Checksum256)> {
        let mut from_ancestors: HashMap<Checksum256, usize> = HashMap::new();
        let mut cur = from_head_id;
        let mut steps = 0usize;
        loop {
            from_ancestors.insert(cur, steps);
            if cur == self.root_block_id {
                break;
            }
            let Some(node) = self.nodes.get(&cur) else {
                break;
            };
            cur = node.previous_id;
            steps += 1;
        }

        let mut to_apply_rev: Vec<Vec<u8>> = Vec::new();
        let mut cur_to = to_head_id;
        loop {
            if let Some(&pop_count) = from_ancestors.get(&cur_to) {
                to_apply_rev.reverse();
                return Ok((pop_count, to_apply_rev, cur_to));
            }
            let node = self.nodes.get(&cur_to).ok_or_else(|| {
                anyhow::anyhow!("missing ancestor {cur_to} while computing fork switch")
            })?;
            let raw = node.raw_signed_block.clone().ok_or_else(|| {
                anyhow::anyhow!("missing raw block bytes at #{} ({cur_to})", node.block_num)
            })?;
            to_apply_rev.push(raw);
            if cur_to == self.root_block_id {
                bail!("no common ancestor found between {from_head_id} and {to_head_id}");
            }
            cur_to = node.previous_id;
        }
    }

    fn record_received_qc_on_branch(
        &mut self,
        start_id: &Checksum256,
        qc: &Qc,
        qc_proof: Option<&VerifiedQcProof>,
    ) {
        let mut cur = *start_id;
        while let Some(node) = self.nodes.get_mut(&cur) {
            if node.block_num == qc.block_num {
                if let Some(proof) = qc_proof {
                    let _ = node
                        .aggregating_qc
                        .set_received_qc_with_proof(qc, Some(proof));
                } else {
                    let _ = node.aggregating_qc.set_received_qc(qc);
                }
                break;
            }
            if node.block_num < qc.block_num || cur == self.root_block_id {
                break;
            }
            cur = node.previous_id;
        }
    }

    fn drain_early_votes(&mut self, block_id: &Checksum256) -> Vec<FinalityVoteMessage> {
        let Some(buffered) = self.early_votes.remove(block_id) else {
            return Vec::new();
        };
        self.early_vote_order.retain(|id| id != block_id);
        let mut accepted = Vec::new();
        if let Some(node) = self.nodes.get_mut(block_id) {
            for vote in buffered {
                if let Ok(VoteIngestOutcome::Accepted { .. }) =
                    node.aggregating_qc.ingest_vote(&vote)
                {
                    if let Some(registry) = &self.vote_targets {
                        registry.mark_voted(block_id, vote.finalizer_key);
                    }
                    accepted.push(vote);
                }
            }
        }
        accepted
    }

    /// Authority description of the finalizer with `key` in the policies of block `block_id`:
    /// the active policy first, then the pending one (Spring `vote_signal_params` active and
    /// pending authorities). `None` when the block is unknown or the key is in neither.
    #[must_use]
    pub fn finalizer_description(
        &self,
        block_id: &Checksum256,
        key: &BlsPublicKey,
    ) -> Option<&str> {
        fn find<'a>(
            policy: &'a antelope_finality::FinalizerPolicy,
            key: &BlsPublicKey,
        ) -> Option<&'a str> {
            policy
                .finalizers
                .iter()
                .find(|f| f.public_key == *key)
                .map(|f| f.description.as_str())
        }
        let hs = &self.nodes.get(block_id)?.header_state;
        find(hs.active_finalizer_policy(), key).or_else(|| {
            hs.pending_finalizer_policy()
                .and_then(|(_, p)| find(p, key))
        })
    }

    /// Ingests a BLS12-381 [`FinalityVoteMessage`], strictly verifying its BLS signature before
    /// aggregation or relay. Unknown-block votes are boundedly buffered (never blindly relayed).
    pub fn ingest_vote(&mut self, vote: &FinalityVoteMessage) -> Result<ForkVoteOutcome> {
        if let Some(node) = self.nodes.get_mut(&vote.block_id) {
            let block_num = node.block_num;
            return match node.aggregating_qc.ingest_vote(vote)? {
                VoteIngestOutcome::Accepted {
                    quorum_newly_met,
                    strong_newly_met,
                } => {
                    // Copies of this vote (and of the node's own votes) relayed back by peers
                    // are duplicates for the off-writer verifier too: no second pairing.
                    if let Some(registry) = &self.vote_targets {
                        registry.mark_voted(&vote.block_id, vote.finalizer_key);
                    }
                    Ok(ForkVoteOutcome::Accepted {
                        block_num,
                        quorum_newly_met,
                        strong_newly_met,
                    })
                }
                VoteIngestOutcome::Duplicate => Ok(ForkVoteOutcome::Duplicate),
                VoteIngestOutcome::UnknownFinalizer => Ok(ForkVoteOutcome::UnknownFinalizer),
                VoteIngestOutcome::InvalidSignature => Ok(ForkVoteOutcome::InvalidSignature),
            };
        }

        // A vote for an unknown block at or below the root (LIB) can never be used (Spring drops
        // votes `<= lib` before any work, PRR-046): do not let it take an early-vote slot.
        if antelope_primitives::BlockHeader::num_from_id(&vote.block_id) <= self.root_block_num {
            return Ok(ForkVoteOutcome::Duplicate);
        }

        // Unknown block ID: buffer boundedly until block arrives (deduplicating per finalizer key).
        let entry = self.early_votes.entry(vote.block_id).or_insert_with(|| {
            self.early_vote_order.push_back(vote.block_id);
            Vec::new()
        });
        if entry.iter().any(|v| v.finalizer_key == vote.finalizer_key) {
            return Ok(ForkVoteOutcome::Duplicate);
        }
        if entry.len() < MAX_EARLY_VOTES_PER_BLOCK {
            entry.push(vote.clone());
        }
        while self.early_votes.len() > MAX_EARLY_VOTE_BLOCKS {
            if let Some(oldest) = self.early_vote_order.pop_front() {
                self.early_votes.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(ForkVoteOutcome::Buffered)
    }

    /// Exact port of Spring `controller.cpp:673-699` (`get_qc_data`):
    /// traverses ancestors backwards from `parent_id` down to `root`, picks the most recent
    /// ancestor with an available `best_qc`, and returns `Some(qc)` iff
    /// `parent.is_qc_claim_needed(qc.to_qc_claim())`.
    pub fn get_qc_data(&self, parent_id: &Checksum256) -> Result<Option<Qc>> {
        let Some(parent) = self.nodes.get(parent_id) else {
            return Ok(None);
        };
        let mut cur = *parent_id;
        while let Some(node) = self.nodes.get(&cur) {
            if let Some(qc) = node.aggregating_qc.get_best_qc(node.block_num)? {
                let claim = QcClaim::from(qc.to_qc_claim());
                if parent.header_state.is_qc_claim_needed(claim) {
                    return Ok(Some(qc));
                }
                return Ok(None);
            }
            if cur == self.root_block_id {
                break;
            }
            cur = node.previous_id;
        }
        Ok(None)
    }

    /// Selects the best ancestor QC for a child of `parent_id` (matching [`Self::get_qc_data`])
    /// together with an optional cryptographically-bound [`VerifiedQcProof`] obtained via
    /// [`AggregatingQc::get_best_qc_with_proof`].
    #[must_use]
    pub fn best_qc_for_parent_with_proof(
        &self,
        parent_id: &Checksum256,
    ) -> Option<(Qc, Option<VerifiedQcProof>)> {
        let parent = self.nodes.get(parent_id)?;
        let mut cur = *parent_id;
        while let Some(node) = self.nodes.get(&cur) {
            let best = match node.aggregating_qc.get_best_qc_with_proof(node.block_num) {
                Ok(Some((qc, proof))) => Some((qc, Some(proof))),
                Ok(None) => None,
                Err(_) => node
                    .aggregating_qc
                    .get_best_qc(node.block_num)
                    .ok()
                    .flatten()
                    .map(|qc| (qc, None)),
            };
            if let Some((qc, proof)) = best {
                let claim = QcClaim::from(qc.to_qc_claim());
                if parent.header_state.is_qc_claim_needed(claim) {
                    return Some((qc, proof));
                }
                return None;
            }
            if cur == self.root_block_id {
                break;
            }
            cur = node.previous_id;
        }
        None
    }

    /// Walks `parent_id`'s ancestry to `incoming_qc.block_num` and returns a locally-backed
    /// [`VerifiedQcProof`] together with its [`QcProofMatchKind`]:
    ///
    /// 1. **Fast Path 1 (`~0.01 us`):** exact `local_qc == *incoming_qc` match against the
    ///    ancestor's best verified QC when quorum and strong/weak classification match.
    /// 2. **Fast Path 2 (`~18 us`):** pure in-memory BLS12-381 G2 subset proof via
    ///    [`AggregatingQc::try_verify_incoming_qc_from_votes`] over individually verified votes
    ///    already cached locally (handling differing voter subsets, weak-from-strong subsets,
    ///    and dual-policy transitions).
    ///
    /// Returns `None` on any miss, tamper, missing ancestor, or validation error so callers fall
    /// back **fail-closed** to full BLS12-381 pairing verification.
    #[must_use]
    pub fn matching_verified_qc_proof_with_kind(
        &self,
        parent_id: &Checksum256,
        incoming_qc: &Qc,
    ) -> Option<(VerifiedQcProof, QcProofMatchKind)> {
        let mut cur = *parent_id;
        while let Some(node) = self.nodes.get(&cur) {
            if node.block_num == incoming_qc.block_num {
                // Fast Path 1 (~0.01 us): exact match with local best verified QC.
                if node.aggregating_qc.is_quorum_met()
                    && node.aggregating_qc.is_strong_met() == incoming_qc.is_strong()
                    && let Ok(Some((local_qc, proof))) =
                        node.aggregating_qc.get_best_qc_with_proof(node.block_num)
                    && local_qc == *incoming_qc
                {
                    return Some((proof, QcProofMatchKind::Exact));
                }
                // Fast Path 2 (~18 us): pure G2 subset proof over individually verified cached
                // votes (handles differing voter subsets, weak-from-strong, and dual policies).
                return node
                    .aggregating_qc
                    .try_verify_incoming_qc_from_votes(incoming_qc)
                    .ok()
                    .flatten()
                    .map(|proof| (proof, QcProofMatchKind::SubsetVotes));
            }
            if node.block_num < incoming_qc.block_num || cur == self.root_block_id {
                break;
            }
            cur = node.previous_id;
        }
        None
    }

    /// Walks `parent_id`'s ancestry to `incoming_qc.block_num` and returns a locally-backed
    /// [`VerifiedQcProof`] via exact match (Fast Path 1) or cached-vote BLS12-381 G2 subset proof
    /// (Fast Path 2).
    ///
    /// Returns `None` on any miss, tamper, missing ancestor, or validation error so callers fall
    /// back **fail-closed** to full BLS12-381 pairing verification.
    #[must_use]
    pub fn matching_verified_qc_proof(
        &self,
        parent_id: &Checksum256,
        incoming_qc: &Qc,
    ) -> Option<VerifiedQcProof> {
        self.matching_verified_qc_proof_with_kind(parent_id, incoming_qc)
            .map(|(proof, _)| proof)
    }

    /// Advances the fork tree root to the canonical irreversible block at `new_lib` and prunes
    /// blocks below `new_lib` plus any non-descendant competing forks.
    pub fn prune_irreversible(&mut self, new_lib: u32) -> usize {
        if new_lib <= self.root_block_num {
            return 0;
        }
        // Locate canonical ancestor at `new_lib`.
        let mut new_root_id = None;
        let mut cur = self.canonical_head_id;
        while let Some(node) = self.nodes.get(&cur) {
            if node.block_num == new_lib {
                new_root_id = Some(cur);
                break;
            }
            if node.block_num < new_lib || cur == self.root_block_id {
                break;
            }
            cur = node.previous_id;
        }
        let Some(root_id) = new_root_id else {
            return 0;
        };

        // Keep only nodes reachable as descendants of `root_id` (plus `root_id` itself) in O(N).
        let mut children: HashMap<Checksum256, Vec<Checksum256>> =
            HashMap::with_capacity(self.nodes.len());
        for (&id, node) in &self.nodes {
            if node.block_num > new_lib {
                children.entry(node.previous_id).or_default().push(id);
            }
        }
        let mut keep: HashSet<Checksum256> = HashSet::with_capacity(self.nodes.len());
        let mut stack = vec![root_id];
        keep.insert(root_id);
        while let Some(parent) = stack.pop() {
            if let Some(kids) = children.get(&parent) {
                for &kid in kids {
                    if keep.insert(kid) {
                        stack.push(kid);
                    }
                }
            }
        }

        let before = self.nodes.len();
        let mut noncanonical_nodes = self.noncanonical_nodes;
        let mut noncanonical_raw_bytes = self.noncanonical_raw_bytes;
        let registry = self.vote_targets.as_deref();
        self.nodes.retain(|id, node| {
            let kept = keep.contains(id);
            if !kept && let Some(registry) = registry {
                registry.remove(id);
            }
            if !kept && !node.canonical {
                noncanonical_nodes = noncanonical_nodes.saturating_sub(1);
                noncanonical_raw_bytes = noncanonical_raw_bytes.saturating_sub(node.raw_len());
            }
            kept
        });
        self.noncanonical_nodes = noncanonical_nodes;
        self.noncanonical_raw_bytes = noncanonical_raw_bytes;
        self.root_block_num = new_lib;
        self.root_block_id = root_id;
        before.saturating_sub(self.nodes.len())
    }
}

// ============================================================================
// Active Savanna Finalizer Pool (`FinalizerVoterPool`) with Shared `SB-04` Store
// ============================================================================

/// Thread-safe handle allowing multiple local finalizer engines to share one atomic
/// [`FileSafetyStore`] (`safety.dat`) without contending on file renames.
pub struct SharedSafetyStore<S: SafetyStore> {
    inner: Arc<Mutex<S>>,
}

impl<S: SafetyStore> Clone for SharedSafetyStore<S> {
    fn clone(&self) -> Self {
        Self {
            inner: Arc::clone(&self.inner),
        }
    }
}

impl<S: SafetyStore> SharedSafetyStore<S> {
    /// Wraps `store` in a shared mutex handle.
    #[must_use]
    pub fn new(store: S) -> Self {
        Self {
            inner: Arc::new(Mutex::new(store)),
        }
    }

    /// Executes a closure against the underlying safety store.
    pub fn with_store<R>(&self, f: impl FnOnce(&S) -> R) -> R {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        f(&guard)
    }
}

impl<S: SafetyStore> SafetyStore for SharedSafetyStore<S> {
    fn load(
        &self,
        public_key: &BlsPublicKey,
    ) -> Result<Option<antelope_finality::FinalizerSafetyInfo>, SafetyStoreError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.load(public_key)
    }

    fn persist_before_vote(
        &mut self,
        public_key: &BlsPublicKey,
        info: &antelope_finality::FinalizerSafetyInfo,
    ) -> Result<(), SafetyStoreError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.persist_before_vote(public_key, info)
    }
}

/// Vote refusal of a [`FinalizerVoterPool`] signer when local voting was paused
/// (`pause_finalizer`, drain, HA handoff) while the round was running (PRR-069, PRR-067).
pub const FINALIZER_VOTING_PAUSED_MSG: &str =
    "local finalizer voting was paused before the vote signature; refusing vote";

/// What a [`PauseCheckedVoteSigner`] signs with.
enum PoolVoteSigner {
    /// Local BLS secret key (Spring `bls_private_key::sign`).
    Local(BlsSecretKey),
    /// Pluggable signer (`[ha_mesh]` lease-gated local key, threshold BLS).
    Custom(Arc<dyn FinalizerVoteSigner>),
}

/// Signer of every [`FinalizerVoterPool`] engine: re-checks the pool's voting pause right
/// before the signature, after the safety record was persisted (`SB-04`), and again before a
/// signature leaves the signer. A vote round that was already running when local voting was
/// paused therefore persists its record but never signs (PRR-069, PRR-067): persisting without
/// signing is the safe direction, a signature after the pause could double vote once the
/// copied `safety.dat` is used by a successor. A wrapped `[ha_mesh]` signer still re-checks
/// its signing lease itself.
struct PauseCheckedVoteSigner {
    public_key: BlsPublicKey,
    inner: PoolVoteSigner,
    voting_paused: Arc<AtomicBool>,
}

impl PauseCheckedVoteSigner {
    fn refuse_if_paused(&self) -> Result<(), FinalityError> {
        if self.voting_paused.load(Ordering::Acquire) {
            return Err(FinalityError::Safety(SafetyStoreError::Io(
                FINALIZER_VOTING_PAUSED_MSG.to_owned(),
            )));
        }
        Ok(())
    }
}

impl FinalizerVoteSigner for PauseCheckedVoteSigner {
    fn public_key(&self) -> BlsPublicKey {
        self.public_key
    }

    fn sign_vote(
        &self,
        block_id: Checksum256,
        finality_digest: &Checksum256,
        strong: bool,
        proposed_fsi: &antelope_finality::FinalizerSafetyInfo,
    ) -> Result<BlsSignature, FinalityError> {
        self.refuse_if_paused()?;
        let sig = match &self.inner {
            PoolVoteSigner::Local(sk) => {
                antelope_finality::bls_sign_vote(sk, finality_digest, strong).map_err(|_| {
                    FinalityError::InvalidQcSignature {
                        block_num: antelope_primitives::BlockHeader::num_from_id(&block_id),
                    }
                })?
            }
            PoolVoteSigner::Custom(signer) => {
                signer.sign_vote(block_id, finality_digest, strong, proposed_fsi)?
            }
        };
        // A pause set while the signature was created (a threshold cosign round trip) drops it.
        self.refuse_if_paused()?;
        Ok(sig)
    }
}

impl<S: PqSafetyStore> PqSafetyStore for SharedSafetyStore<S> {
    fn load_pq(
        &self,
        key_id: &PqFinalizerKeyId,
    ) -> Result<Option<PqSafetyRecord>, SafetyStoreError> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.load_pq(key_id)
    }

    fn persist_pq_before_vote(
        &mut self,
        key_id: &PqFinalizerKeyId,
        record: &PqSafetyRecord,
    ) -> Result<(), SafetyStoreError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.persist_pq_before_vote(key_id, record)
    }

    fn apply_crash_jump_stride(
        &mut self,
        key_id: &PqFinalizerKeyId,
        stride: u64,
    ) -> Result<PqLeafState, SafetyStoreError> {
        let mut guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.apply_crash_jump_stride(key_id, stride)
    }

    fn leaves_remaining(&self, key_id: &PqFinalizerKeyId) -> Option<(u64, u64)> {
        let guard = self
            .inner
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.leaves_remaining(key_id)
    }
}

/// Manages `0..N` local BLS12-381 Savanna finalizer voting engines sharing a single durable
/// [`SafetyStore`] (`SB-04` persist-before-vote + `maybe_update_fsi_from_qc` restart guard).
pub struct FinalizerVoterPool<S: SafetyStore> {
    shared_store: SharedSafetyStore<S>,
    engines: Vec<SavannaFinalityEngine<SharedSafetyStore<S>>>,
    /// Voting pause every engine's signer re-checks right before each signature.
    voting_paused: Arc<AtomicBool>,
}

impl FinalizerVoterPool<FileSafetyStore> {
    /// Opens `safety_path` with strict Unix `fsync` durability (or explicit non-durable dev opt-in
    /// on Windows when `allow_non_durable_dev == true`) and initializes one
    /// [`SavannaFinalityEngine`] per configured local BLS12-381 finalizer secret key.
    pub fn open_file_backed(
        safety_path: &Path,
        allow_non_durable_dev: bool,
        head_state: &SavannaBlockHeaderState,
        secret_keys: Vec<BlsSecretKey>,
    ) -> Result<Self> {
        let store = if allow_non_durable_dev {
            FileSafetyStore::open_without_dir_sync_for_dev(safety_path)
        } else {
            FileSafetyStore::open(safety_path)
        }
        .with_context(|| {
            format!(
                "failed opening Savanna finalizer safety store at {}",
                safety_path.display()
            )
        })?;
        Self::new_with_store(store, head_state, secret_keys)
            .context("failed initializing SavannaFinalityEngine pool")
    }
}

impl<S: SafetyStore> FinalizerVoterPool<S> {
    /// Initializes a finalizer voter pool backed by `store` using classical local secret keys.
    pub fn new_with_store(
        store: S,
        head_state: &SavannaBlockHeaderState,
        secret_keys: Vec<BlsSecretKey>,
    ) -> Result<Self, FinalityError> {
        Self::new_with_signers(store, head_state, secret_keys, Vec::new())
    }

    /// Initializes a finalizer voter pool backed by `store`, supporting both classical local
    /// [`BlsSecretKey`]s and pluggable [`FinalizerVoteSigner`]s (such as Track P5 Phase 2 `t-of-n`
    /// Threshold BLS12-381 DVT signers).
    pub fn new_with_signers(
        store: S,
        head_state: &SavannaBlockHeaderState,
        secret_keys: Vec<BlsSecretKey>,
        custom_signers: Vec<Arc<dyn FinalizerVoteSigner>>,
    ) -> Result<Self, FinalityError> {
        let shared_store = SharedSafetyStore::new(store);
        let initial_lock = head_state
            .core()
            .get_block_reference(head_state.last_final_block_num())
            .cloned()
            .unwrap_or_else(|_| head_state.make_block_ref());
        let active_pol = head_state.active_finalizer_policy().clone();
        let pending_pol = head_state
            .pending_finalizer_policy()
            .map(|(_, p)| p.clone());

        let voting_paused = Arc::new(AtomicBool::new(false));
        let signers = secret_keys
            .into_iter()
            .map(|sk| (sk.public_key(), PoolVoteSigner::Local(sk)))
            .chain(
                custom_signers
                    .into_iter()
                    .map(|signer| (signer.public_key(), PoolVoteSigner::Custom(signer))),
            );
        let mut engines = Vec::new();
        for (public_key, inner) in signers {
            let signer: Arc<dyn FinalizerVoteSigner> = Arc::new(PauseCheckedVoteSigner {
                public_key,
                inner,
                voting_paused: Arc::clone(&voting_paused),
            });
            let eng = SavannaFinalityEngine::new_with_signer(
                head_state.core().clone(),
                active_pol.clone(),
                pending_pol.clone(),
                shared_store.clone(),
                signer,
                initial_lock.clone(),
            )?;
            engines.push(eng);
        }

        Ok(Self {
            shared_store,
            engines,
            voting_paused,
        })
    }

    /// The voting pause every engine re-checks right before each signature; set it to stop
    /// signing, including in a round that is already running (its record is still persisted).
    #[must_use]
    pub fn voting_pause_flag(&self) -> Arc<AtomicBool> {
        Arc::clone(&self.voting_paused)
    }

    /// Returns the number of configured local BLS12-381 finalizer keys.
    #[must_use]
    pub fn len(&self) -> usize {
        self.engines.len()
    }

    /// Returns `true` iff no local finalizer keys are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.engines.is_empty()
    }

    /// Returns the public keys of the local finalizers, in engine order.
    #[must_use]
    pub fn local_public_keys(&self) -> Vec<BlsPublicKey> {
        self.engines
            .iter()
            .filter_map(SavannaFinalityEngine::local_public_key)
            .collect()
    }

    /// Returns a handle to the underlying shared [`SafetyStore`].
    #[must_use]
    pub const fn shared_store(&self) -> &SharedSafetyStore<S> {
        &self.shared_store
    }

    /// Monotonically reloads every local finalizer engine's in-memory [`FinalizerSafetyInfo`]
    /// from the shared [`SafetyStore`] (used by `[ha_mesh]` after receiving replicated
    /// `safety.dat` bytes or upon promotion to Active).
    pub fn reload_safety_from_store(&mut self) -> Result<bool, FinalityError> {
        let mut any = false;
        for eng in &mut self.engines {
            any |= eng.reload_safety_from_store()?;
        }
        Ok(any)
    }

    /// Fast-forwards finalizer safety info (`fsi.{lock, last_vote}`) from an incoming verified
    /// strong QC before this node casts its first vote after startup (`controller.cpp:4318-4324`,
    /// `finalizer.cpp:162-191`), including on accepted non-head blocks.
    ///
    /// Each engine is isolated: one key's persist failure is reported in
    /// [`VoteRound::failures`] and never stops the other keys (PRR-069).
    pub fn maybe_update_fsi_from_block_qc(
        &mut self,
        received_qc: &Qc,
        qc_target_state: &SavannaBlockHeaderState,
    ) -> VoteRound {
        let mut round = VoteRound::default();
        if self.engines.is_empty() || !received_qc.is_strong() {
            return round;
        }
        let target_ref = qc_target_state.make_block_ref();
        let target_active = qc_target_state.active_finalizer_policy();
        let target_pending = qc_target_state.pending_finalizer_policy().map(|(_, p)| p);
        for eng in &mut self.engines {
            match eng.maybe_update_fsi_from_qc(
                &target_ref,
                qc_target_state.core(),
                received_qc,
                target_active,
                target_pending,
            ) {
                Ok(updated) => round.fast_forwarded |= updated,
                Err(err) => round.failures.push((eng.local_public_key(), err)),
            }
        }
        round
    }

    /// Evaluates Savanna finalizer voting rules on a newly validated/accepted block:
    /// 1. If the block carried a verified strong `received_qc` for `qc_target_state`, invokes
    ///    `maybe_update_fsi_from_qc` before any first local vote on restart (`finalizer.cpp:162-191`).
    /// 2. Updates every engine's tracked head core & policies.
    /// 3. Evaluates `maybe_vote` (persisting `safety.dat` strictly *before* signing — `SB-04`),
    ///    returning all signed BLS12-381 [`FinalityVoteMessage`]s to aggregate & gossip.
    ///
    /// Never fails as a whole (PRR-069): a key whose fast-forward, persist or signature fails
    /// casts no vote and is reported in [`VoteRound::failures`], while every other key still
    /// votes. Spring's `my_finalizers_t::maybe_vote` saves one safety file for all keys and drops
    /// every vote when that save fails; this pool deliberately isolates keys instead, because
    /// each engine persists its own record before its own signature, so `SB-04` still holds per
    /// key. A key whose fast-forward failed skips this round's vote, since its in-memory safety
    /// info may lag a vote it already cast.
    pub fn on_block_accepted(
        &mut self,
        accepted: &SavannaBlockHeaderState,
        received_qc: Option<&Qc>,
        qc_target_state: Option<&SavannaBlockHeaderState>,
    ) -> VoteRound {
        let mut round = VoteRound::default();
        if self.engines.is_empty() {
            return round;
        }

        let mut fast_forward_failed = vec![false; self.engines.len()];
        if let (Some(qc), Some(target)) = (received_qc, qc_target_state)
            && qc.is_strong()
        {
            let target_ref = target.make_block_ref();
            let target_active = target.active_finalizer_policy();
            let target_pending = target.pending_finalizer_policy().map(|(_, p)| p);
            for (idx, eng) in self.engines.iter_mut().enumerate() {
                match eng.maybe_update_fsi_from_qc(
                    &target_ref,
                    target.core(),
                    qc,
                    target_active,
                    target_pending,
                ) {
                    Ok(updated) => round.fast_forwarded |= updated,
                    Err(err) => {
                        fast_forward_failed[idx] = true;
                        round.failures.push((eng.local_public_key(), err));
                    }
                }
            }
        }

        let candidate_ref = accepted.make_block_ref();
        let active_pol = accepted.active_finalizer_policy();
        let pending_pol = accepted.pending_finalizer_policy().map(|(_, p)| p);
        for (idx, eng) in self.engines.iter_mut().enumerate() {
            eng.set_core(accepted.core().clone());
            if let Err(err) = eng.set_policies(active_pol.clone(), pending_pol.cloned()) {
                round.failures.push((eng.local_public_key(), err));
                continue;
            }
            if fast_forward_failed[idx] {
                continue;
            }
            match eng.maybe_vote(&candidate_ref, accepted.core(), active_pol, pending_pol) {
                Ok(Some(vote)) => round.votes.push(vote),
                Ok(None) => {}
                Err(err) => round.failures.push((eng.local_public_key(), err)),
            }
        }
        round
    }
}

/// Outcome of one [`FinalizerVoterPool`] round with per-engine isolation (PRR-069).
#[derive(Debug, Default)]
pub struct VoteRound {
    /// Signed votes of every key whose safety record was persisted first (`SB-04`).
    pub votes: Vec<FinalityVoteMessage>,
    /// Whether any key's safety info was fast-forwarded from a verified strong QC.
    pub fast_forwarded: bool,
    /// Keys that cast no vote (or were not fast-forwarded) this round, with the reason.
    pub failures: Vec<(Option<BlsPublicKey>, FinalityError)>,
}

// ============================================================================
// Active Post-Quantum Savanna Finalizer Pool & Fork Tracker (`PQ_SAVANNA_FINALITY`)
// ============================================================================

/// Local Post-Quantum (or transition BLS12-381) Savanna finalizer signing key.
pub enum PqFinalizerSigner {
    /// Classical BLS12-381 finalizer key (used during live BLS -> PQ dual-policy cutover).
    Bls(BlsSecretKey),
    /// FIPS 204 `ML-DSA-87` (CNSA 2.0 Category 5) stateless finalizer key.
    MlDsa87(Box<MlDsaSecretKey>),
    /// FIPS 204 `ML-DSA-65` (NIST Category 3) stateless finalizer key.
    MlDsa65(Box<MlDsa65SecretKey>),
    /// Experimental Draft FIPS 206 `FN-DSA-512` (Falcon-512, devnet-only) stateless finalizer key.
    FnDsa512(Box<FnDsa512SecretKey>),
    /// Experimental Draft FIPS 206 `FN-DSA-1024` (Falcon-1024, devnet-only) stateless finalizer key.
    FnDsa1024(Box<FnDsa1024SecretKey>),
    /// Stateful hash-based RFC 8554 `LMS` finalizer key (strict `SB-04` leaf reservation required).
    Lms(Box<LmsSecretState>),
}

impl fmt::Debug for PqFinalizerSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bls(_) => f.write_str("PqFinalizerSigner::Bls(<redacted>)"),
            Self::MlDsa87(_) => f.write_str("PqFinalizerSigner::MlDsa87(<redacted>)"),
            Self::MlDsa65(_) => f.write_str("PqFinalizerSigner::MlDsa65(<redacted>)"),
            Self::FnDsa512(_) => f.write_str("PqFinalizerSigner::FnDsa512(<redacted>)"),
            Self::FnDsa1024(_) => f.write_str("PqFinalizerSigner::FnDsa1024(<redacted>)"),
            Self::Lms(s) => f
                .debug_struct("PqFinalizerSigner::Lms")
                .field("next_leaf_index", &s.next_leaf_index())
                .field("max_leaves", &s.max_leaves())
                .finish(),
        }
    }
}

impl PqFinalizerSigner {
    /// Returns the wire [`WireFinalizerPublicKey`] matching this signer.
    #[must_use]
    pub fn wire_public_key(&self) -> WireFinalizerPublicKey {
        match self {
            Self::Bls(sk) => WireFinalizerPublicKey::Bls(sk.public_key().0),
            Self::MlDsa87(sk) => {
                WireFinalizerPublicKey::MlDsa87(Box::new(*sk.public_key().as_bytes()))
            }
            Self::MlDsa65(sk) => {
                WireFinalizerPublicKey::MlDsa65(Box::new(*sk.public_key().as_bytes()))
            }
            Self::FnDsa512(sk) => {
                WireFinalizerPublicKey::FnDsa512(Box::new(*sk.public_key().as_bytes()))
            }
            Self::FnDsa1024(sk) => {
                WireFinalizerPublicKey::FnDsa1024(Box::new(*sk.public_key().as_bytes()))
            }
            Self::Lms(st) => WireFinalizerPublicKey::LmsHss(st.public_key().to_bytes().to_vec()),
        }
    }

    /// Returns `SHA-256(public_key_bytes)` key hint identifying this finalizer on the wire.
    #[must_use]
    pub fn key_hint(&self) -> [u8; 32] {
        self.wire_public_key().key_hint()
    }

    /// Returns the canonical `safety.dat` v2 [`PqFinalizerKeyId`].
    #[must_use]
    pub fn key_id(&self) -> PqFinalizerKeyId {
        PqFinalizerKeyId::from_wire_public_key(&self.wire_public_key())
    }

    /// Returns total one-time leaf capacity (`> 0` for stateful `LMS`; `0` for stateless schemes).
    #[must_use]
    pub fn max_leaves(&self) -> u64 {
        match self {
            Self::Lms(st) => st.max_leaves(),
            _ => 0,
        }
    }

    fn sign_vote(
        &mut self,
        strong_digest: &Checksum256,
        strong: bool,
        reserved_leaf: Option<u64>,
    ) -> Result<PqQcVoteSignature, FinalityError> {
        match self {
            Self::Bls(sk) => pq_sign_vote_bls(sk.as_bytes(), strong_digest, strong),
            Self::MlDsa87(sk) => pq_sign_vote_mldsa(sk, strong_digest, strong),
            Self::MlDsa65(sk) => pq_sign_vote_mldsa65(sk, strong_digest, strong),
            Self::FnDsa512(sk) => pq_sign_vote_fndsa512(sk, strong_digest, strong),
            Self::FnDsa1024(sk) => pq_sign_vote_fndsa1024(sk, strong_digest, strong),
            Self::Lms(st) => {
                let q = reserved_leaf.ok_or_else(|| {
                    FinalityError::Safety(SafetyStoreError::MonotonicityViolation {
                        detail: "stateful LMS vote signing requires SB-04 pre-reserved leaf index"
                            .into(),
                    })
                })?;
                let sig = if strong {
                    st.sign_at_leaf(q, strong_digest.as_bytes())
                } else {
                    let weak_msg = savanna_weak_digest(strong_digest);
                    st.sign_at_leaf(q, &weak_msg)
                }
                .map_err(|_| FinalityError::InvalidQcSignature { block_num: 0 })?;
                Ok(PqQcVoteSignature::LmsHss(sig.to_bytes()))
            }
        }
    }
}

struct PqVoterEntry {
    signer: PqFinalizerSigner,
    key_id: PqFinalizerKeyId,
    key_hint: [u8; 32],
    safety: FinalizerSafetyInfo,
}

/// Manages `0..N` local Post-Quantum Savanna finalizer voters sharing a single `SB-04`
/// `safety.dat` v2 [`PqSafetyStore`] (enforcing strict persist-before-vote monotonicity for both
/// Savanna BFT `last_vote`/`lock` AND stateful `LMS` one-time leaf indices).
pub struct PqFinalizerVoterPool<S: PqSafetyStore> {
    shared_store: SharedSafetyStore<S>,
    voters: Vec<PqVoterEntry>,
}

impl PqFinalizerVoterPool<FileSafetyStore> {
    /// Opens `safety_path` (`safety.dat` v2) and initializes one voter per configured PQ signer.
    pub fn open_file_backed(
        safety_path: &Path,
        allow_non_durable_dev: bool,
        initial_lock: BlockRef,
        signers: Vec<PqFinalizerSigner>,
    ) -> Result<Self> {
        let store = if allow_non_durable_dev {
            FileSafetyStore::open_without_dir_sync_for_dev(safety_path)
        } else {
            FileSafetyStore::open(safety_path)
        }
        .with_context(|| {
            format!(
                "failed opening PQ Savanna finalizer safety store at {}",
                safety_path.display()
            )
        })?;
        Self::new_with_store(store, initial_lock, signers)
            .context("failed initializing PqFinalizerVoterPool")
    }
}

impl<S: PqSafetyStore> PqFinalizerVoterPool<S> {
    /// Initializes a PQ finalizer voter pool backed by `store`, restoring any previously persisted
    /// `safety.dat` v2 watermarks per key before allowing any vote.
    pub fn new_with_store(
        store: S,
        initial_lock: BlockRef,
        signers: Vec<PqFinalizerSigner>,
    ) -> Result<Self, FinalityError> {
        let shared_store = SharedSafetyStore::new(store);
        let mut voters = Vec::with_capacity(signers.len());
        for mut signer in signers {
            let key_id = signer.key_id();
            let key_hint = signer.key_hint();
            let persisted = shared_store.load_pq(&key_id)?;
            let safety = match persisted {
                Some(rec) => {
                    if let PqFinalizerSigner::Lms(st) = &mut signer
                        && rec.leaf_state.next_leaf_index > st.next_leaf_index()
                    {
                        let delta = rec.leaf_state.next_leaf_index - st.next_leaf_index();
                        st.advance_leaf_stride(delta);
                    }
                    rec.safety
                }
                None => FinalizerSafetyInfo {
                    last_vote: None,
                    lock: Some(initial_lock.clone()),
                    other_branch_latest_time: BlockSlot::ZERO,
                },
            };
            voters.push(PqVoterEntry {
                signer,
                key_id,
                key_hint,
                safety,
            });
        }
        Ok(Self {
            shared_store,
            voters,
        })
    }

    /// Returns the number of configured local PQ finalizer signers.
    #[must_use]
    pub fn len(&self) -> usize {
        self.voters.len()
    }

    /// Returns `true` iff no local PQ finalizer signers are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.voters.is_empty()
    }

    /// Returns a handle to the underlying shared [`PqSafetyStore`].
    #[must_use]
    pub const fn shared_store(&self) -> &SharedSafetyStore<S> {
        &self.shared_store
    }

    /// Evaluates Savanna voting rules for every local PQ signer participating in `active_policy`
    /// or `pending_policy`, strictly persisting `safety.dat` v2 (`SB-04`) BEFORE signing any vote.
    pub fn on_block_accepted(
        &mut self,
        candidate: &BlockRef,
        candidate_core: &FinalityCore,
        active_policy: &PqFinalizerPolicy,
        pending_policy: Option<&PqFinalizerPolicy>,
    ) -> Result<Vec<PqVoteMessage>, FinalityError> {
        if self.voters.is_empty() {
            return Ok(Vec::new());
        }
        let mut votes = Vec::new();
        for entry in &mut self.voters {
            let in_active = active_policy
                .finalizers
                .iter()
                .any(|f| f.key_hint() == entry.key_hint);
            let in_pending = pending_policy
                .is_some_and(|p| p.finalizers.iter().any(|f| f.key_hint() == entry.key_hint));
            if !in_active && !in_pending {
                continue;
            }
            let eval = decide_vote_for_core(&entry.safety, candidate, candidate_core);
            let strong = match eval.decision {
                VoteDecision::Strong => true,
                VoteDecision::Weak => false,
                VoteDecision::NoVote => continue,
            };
            // SB-04 strict durability barrier BEFORE signing:
            let max_leaves = entry.signer.max_leaves();
            let reserved_leaf = if max_leaves > 0 {
                let q = self.shared_store.reserve_pq_leaf_before_vote(
                    &entry.key_id,
                    &eval.updated_fsi,
                    max_leaves,
                )?;
                Some(q)
            } else {
                let rec = PqSafetyRecord {
                    safety: eval.updated_fsi.clone(),
                    leaf_state: PqLeafState::stateless(),
                };
                self.shared_store
                    .persist_pq_before_vote(&entry.key_id, &rec)?;
                None
            };
            entry.safety = eval.updated_fsi;
            let signature =
                entry
                    .signer
                    .sign_vote(&candidate.finality_digest, strong, reserved_leaf)?;
            votes.push(PqVoteMessage {
                block_id: candidate.block_id,
                strong,
                key_hint: entry.key_hint,
                signature,
            });
        }
        Ok(votes)
    }
}

struct PqForkBlockEntry {
    block_num: u32,
    previous: Checksum256,
    aggregating_qc: AggregatingPqQc,
}

/// Live multi-block Post-Quantum Savanna vote aggregator and gossip-verification cache tracker.
///
/// Tracks per-block [`AggregatingPqQc`] state, boundedly buffers out-of-order early PQ votes until
/// their block arrives, emits opaque [`VerifiedPqQcProof`]s on quorum attainment, and accelerates
/// incoming remote `PqQc` verification via [`AggregatingPqQc::verify_incoming_pq_qc_using_cache`].
#[derive(Default)]
pub struct PqSavannaForkTracker {
    blocks: HashMap<Checksum256, PqForkBlockEntry>,
    early_votes: HashMap<Checksum256, Vec<PqVoteMessage>>,
    early_vote_order: VecDeque<Checksum256>,
}

impl PqSavannaForkTracker {
    /// Creates an empty PQ fork vote tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a newly accepted block and drains any boundedly buffered early PQ votes for it,
    /// returning all early votes that verified and were accepted into the block's aggregator.
    pub fn register_block(
        &mut self,
        block_id: Checksum256,
        block_num: u32,
        previous: Checksum256,
        strong_digest: Checksum256,
        active_policy: Arc<PqFinalizerPolicy>,
        pending_policy: Option<Arc<PqFinalizerPolicy>>,
    ) -> Result<Vec<PqVoteMessage>, FinalityError> {
        if let std::collections::hash_map::Entry::Vacant(e) = self.blocks.entry(block_id) {
            let agg = AggregatingPqQc::new(strong_digest, active_policy, pending_policy)?;
            e.insert(PqForkBlockEntry {
                block_num,
                previous,
                aggregating_qc: agg,
            });
        }
        let mut accepted = Vec::new();
        if let Some(buffered) = self.early_votes.remove(&block_id)
            && let Some(entry) = self.blocks.get_mut(&block_id)
        {
            for vote in buffered {
                if matches!(
                    entry.aggregating_qc.ingest_vote(&vote),
                    Ok(VoteIngestOutcome::Accepted { .. })
                ) {
                    accepted.push(vote);
                }
            }
        }
        Ok(accepted)
    }

    /// Verifies and ingests an incoming [`PqVoteMessage`], buffering it boundedly if its target
    /// block has not yet arrived.
    pub fn ingest_pq_vote(&mut self, vote: &PqVoteMessage) -> Result<ForkVoteOutcome> {
        if let Some(entry) = self.blocks.get_mut(&vote.block_id) {
            let block_num = entry.block_num;
            return match entry.aggregating_qc.ingest_vote(vote)? {
                VoteIngestOutcome::Accepted {
                    quorum_newly_met,
                    strong_newly_met,
                } => Ok(ForkVoteOutcome::Accepted {
                    block_num,
                    quorum_newly_met,
                    strong_newly_met,
                }),
                VoteIngestOutcome::Duplicate => Ok(ForkVoteOutcome::Duplicate),
                VoteIngestOutcome::UnknownFinalizer => Ok(ForkVoteOutcome::UnknownFinalizer),
                VoteIngestOutcome::InvalidSignature => Ok(ForkVoteOutcome::InvalidSignature),
            };
        }

        // Unknown block ID: buffer boundedly until block arrives (deduplicating per key_hint).
        let is_new_block = !self.early_votes.contains_key(&vote.block_id);
        let bucket = self.early_votes.entry(vote.block_id).or_default();
        if bucket.iter().any(|v| v.key_hint == vote.key_hint) {
            return Ok(ForkVoteOutcome::Duplicate);
        }
        if bucket.len() < MAX_EARLY_VOTES_PER_BLOCK {
            bucket.push(vote.clone());
        }
        if is_new_block {
            self.early_vote_order.push_back(vote.block_id);
        }
        while self.early_votes.len() > MAX_EARLY_VOTE_BLOCKS {
            if let Some(oldest) = self.early_vote_order.pop_front() {
                self.early_votes.remove(&oldest);
            } else {
                break;
            }
        }
        Ok(ForkVoteOutcome::Buffered)
    }

    /// Walks ancestors backwards starting at `parent_id` and returns the most recent `(PqQc, VerifiedPqQcProof)`
    /// pair ready to attach as `BlockExtension::PqQuorumCertificate` (ID `4`) to a newly produced child block.
    pub fn best_pq_qc_for_parent_with_proof(
        &self,
        parent_id: &Checksum256,
        min_block_num_exclusive: u32,
        max_ancestor_depth: usize,
    ) -> Result<Option<(PqQc, VerifiedPqQcProof)>, FinalityError> {
        let mut cursor = *parent_id;
        for _ in 0..max_ancestor_depth {
            let Some(entry) = self.blocks.get(&cursor) else {
                break;
            };
            if entry.block_num <= min_block_num_exclusive {
                break;
            }
            if let Some(pair) = entry
                .aggregating_qc
                .extract_best_pq_qc_with_proof(entry.block_num)?
            {
                return Ok(Some(pair));
            }
            if entry.previous == Checksum256::ZERO {
                break;
            }
            cursor = entry.previous;
        }
        Ok(None)
    }

    /// Accelerates verification of an incoming remote block's [`PqQc`] using previously verified
    /// gossip votes, returning `Some((proof, cache_hits, uncached_verified))` when `target_block_id`
    /// is tracked locally.
    pub fn verify_incoming_pq_qc_using_cache(
        &self,
        target_block_id: &Checksum256,
        incoming_qc: &PqQc,
    ) -> Result<Option<(VerifiedPqQcProof, usize, usize)>, FinalityError> {
        let Some(entry) = self.blocks.get(target_block_id) else {
            return Ok(None);
        };
        entry
            .aggregating_qc
            .verify_incoming_pq_qc_using_cache(incoming_qc)
            .map(Some)
    }

    /// Records a verified incoming [`PqQc`] + [`VerifiedPqQcProof`] on `target_block_id`.
    pub fn record_received_pq_qc_with_proof(
        &mut self,
        target_block_id: &Checksum256,
        qc: PqQc,
        proof: VerifiedPqQcProof,
    ) -> Result<bool, FinalityError> {
        let Some(entry) = self.blocks.get_mut(target_block_id) else {
            return Ok(false);
        };
        entry
            .aggregating_qc
            .set_received_pq_qc_with_proof(&qc, Some(&proof))?;
        Ok(true)
    }

    /// Prunes tracked blocks strictly below `lib` to keep memory strictly bounded.
    pub fn prune_below_lib(&mut self, lib: u32) {
        self.blocks.retain(|_, entry| entry.block_num >= lib);
    }

    /// Returns the number of currently tracked blocks.
    #[must_use]
    pub fn tracked_blocks(&self) -> usize {
        self.blocks.len()
    }
}

/// Computes the wire [`BlockSlot`] for wall-clock Unix time `now_us` under `timing`
/// (flooring to the current slot boundary).
#[must_use]
pub fn unix_us_to_slot(now_us: i64, timing: &TimingSpec) -> BlockSlot {
    let Ok(interval_ms_i64) = i64::try_from(timing.block_interval_ms) else {
        return BlockSlot::ZERO;
    };
    let interval_us = interval_ms_i64.saturating_mul(1_000);
    let epoch_us = timing.epoch_ms.saturating_mul(1_000);
    if interval_us <= 0 || now_us <= epoch_us {
        return BlockSlot::ZERO;
    }
    let slots = (now_us - epoch_us) / interval_us;
    BlockSlot::new(u32::try_from(slots).unwrap_or(u32::MAX))
}

/// Returns current wall-clock Unix time in microseconds.
#[must_use]
pub fn current_unix_us() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| i64::try_from(d.as_micros()).unwrap_or(i64::MAX))
        .unwrap_or(0)
}

/// Injectable wall clock returning Unix time in microseconds (PRR-043). Every chain-writer time
/// decision reads it, so tests can drive production with a manual clock.
pub type WallClock = Arc<dyn Fn() -> i64 + Send + Sync>;

/// The system [`WallClock`] ([`current_unix_us`]).
#[must_use]
pub fn system_wall_clock() -> WallClock {
    Arc::new(current_unix_us)
}

/// Returns current wall-clock Unix time in whole seconds.
#[must_use]
pub fn current_unix_sec() -> u32 {
    u32::try_from(current_unix_us() / 1_000_000).unwrap_or(u32::MAX)
}

/// Returns `true` iff `slot` is the final block of a producer's contiguous round slice
/// (`(slot + 1) % blocks_per_round == 0`).
#[must_use]
pub const fn is_last_block_of_round(slot: BlockSlot, timing: &TimingSpec) -> bool {
    if timing.blocks_per_round == 0 {
        return false;
    }
    slot.as_u32()
        .wrapping_add(1)
        .is_multiple_of(timing.blocks_per_round)
}

/// Lower bound the configuration still enforces on the deprecated `produce_time_offset_us` /
/// `last_block_time_offset_us` keys (`-450 ms`). They no longer affect production timing, which
/// follows Spring's `produce-block-offset-ms` schedule (see [`plan_wall_clock_production`]).
pub const MAX_EARLY_PRODUCE_OFFSET_US: i32 = -450_000;

/// Spring `produce-block-offset-ms` default (`config::default_produce_block_offset_ms`): the
/// last block of a round is released this many milliseconds before its slot timestamp.
pub const DEFAULT_PRODUCE_BLOCK_OFFSET_MS: u32 = 450;

/// Spring `set_produce_block_offset` (`producer_plugin.cpp`), generalized over [`TimingSpec`]:
/// the per-block wall-clock effort `block_interval_us - offset_ms * 1000 / blocks_per_round`, in
/// microseconds. Errors unless `offset_ms < blocks_per_round * block_interval_ms` (Spring's
/// `[0, producer_repetitions * block_interval_ms)` range).
pub fn produce_block_cpu_effort_us(
    timing: &TimingSpec,
    produce_block_offset_ms: u32,
) -> Result<i64> {
    let interval_us = i64::try_from(timing.block_interval_ms)
        .ok()
        .and_then(|ms| ms.checked_mul(1_000))
        .filter(|us| *us > 0)
        .context("block_interval_ms must be > 0")?;
    let reps = i64::from(timing.blocks_per_round);
    anyhow::ensure!(reps > 0, "blocks_per_round must be > 0");
    let round_ms = reps.saturating_mul(interval_us / 1_000);
    anyhow::ensure!(
        i64::from(produce_block_offset_ms) < round_ms,
        "produce_block_offset_ms {produce_block_offset_ms} must be in [0, {round_ms})"
    );
    Ok(interval_us - i64::from(produce_block_offset_ms) * 1_000 / reps)
}

/// The `produce_block_offset_ms` a node starts with on a chain with `timing`: `configured_ms`
/// when it is in Spring's range ([`produce_block_cpu_effort_us`]). Only the default
/// ([`DEFAULT_PRODUCE_BLOCK_OFFSET_MS`]) falls back to `0` on a chain whose round is too short
/// for it (the behavior of [`default_produce_block_cpu_effort_us`]); any other out-of-range
/// value is a startup error.
pub fn resolve_startup_produce_block_offset_ms(
    timing: &TimingSpec,
    configured_ms: u32,
) -> Result<u32> {
    match produce_block_cpu_effort_us(timing, configured_ms) {
        Ok(_) => Ok(configured_ms),
        Err(_)
            if configured_ms == DEFAULT_PRODUCE_BLOCK_OFFSET_MS
                && produce_block_cpu_effort_us(timing, 0).is_ok() =>
        {
            Ok(0)
        }
        Err(err) => Err(err.context("invalid [producer].produce_block_offset_ms")),
    }
}

/// Spring's per-block effort for [`DEFAULT_PRODUCE_BLOCK_OFFSET_MS`]. A chain whose round is
/// too short for the default offset (`blocks_per_round * block_interval_ms <= 450`) gets the
/// whole block interval (offset `0`) instead of refusing to produce.
#[must_use]
pub fn default_produce_block_cpu_effort_us(timing: &TimingSpec) -> i64 {
    produce_block_cpu_effort_us(timing, DEFAULT_PRODUCE_BLOCK_OFFSET_MS)
        .or_else(|_| produce_block_cpu_effort_us(timing, 0))
        .unwrap_or(0)
}

/// Spring `block_timing_util::production_round_block_start_time`, in Unix microseconds:
/// `ts(round_start_slot - 1) + effort * (slot % blocks_per_round)`.
pub fn production_round_block_start_time_us(
    timing: &TimingSpec,
    effort_us: i64,
    slot: BlockSlot,
) -> Result<i64> {
    let reps = timing.blocks_per_round;
    anyhow::ensure!(reps > 0, "blocks_per_round must be > 0");
    let interval_us = i64::try_from(timing.block_interval_ms)
        .ok()
        .and_then(|ms| ms.checked_mul(1_000))
        .context("block_interval_ms out of range")?;
    let round_start = i64::from(slot.as_u32() - slot.as_u32() % reps);
    let round_index = i64::from(slot.as_u32() % reps);
    timing
        .epoch_ms
        .checked_mul(1_000)
        .and_then(|epoch_us| epoch_us.checked_add((round_start - 1).checked_mul(interval_us)?))
        .and_then(|prev_ts| prev_ts.checked_add(effort_us.checked_mul(round_index)?))
        .context("production round start time overflow")
}

/// Spring `block_timing_util::calculate_producing_block_deadline`, in Unix microseconds:
/// `production_round_block_start_time(slot) + effort`.
pub fn calculate_producing_block_deadline_us(
    timing: &TimingSpec,
    effort_us: i64,
    slot: BlockSlot,
) -> Result<i64> {
    production_round_block_start_time_us(timing, effort_us, slot)?
        .checked_add(effort_us)
        .context("production deadline overflow")
}

/// Spring `producer_plugin` `calculate_pending_block_time` on a producer node:
/// `block_timestamp(max(now, head.timestamp)).next()`, i.e. `max(floor(now), head_slot) + 1`.
#[must_use]
pub fn calculate_pending_block_slot(
    now_us: i64,
    head_slot: BlockSlot,
    timing: &TimingSpec,
) -> BlockSlot {
    let base = unix_us_to_slot(now_us, timing).max(head_slot);
    BlockSlot::new(base.as_u32().saturating_add(1))
}

/// What the wall-clock production loop should do at one tick (see
/// [`plan_wall_clock_production`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProductionPlan {
    /// The pending block `slot` may not start before Unix time `unix_us`
    /// ([`production_round_block_start_time_us`]).
    WaitUntil {
        /// Pending block slot.
        slot: BlockSlot,
        /// Spring start time of `slot` (Unix microseconds).
        unix_us: i64,
    },
    /// Build the pending block `slot` now; candidate transactions stop at `deadline_unix_us`
    /// (Spring `calculate_producing_block_deadline`). The block is produced even when the
    /// deadline already passed, as in Spring.
    Produce {
        /// Pending block slot.
        slot: BlockSlot,
        /// Wall-clock cutoff for candidate transactions (Unix microseconds).
        deadline_unix_us: i64,
    },
}

impl ProductionPlan {
    /// Pending block slot of the plan.
    #[must_use]
    pub const fn slot(&self) -> BlockSlot {
        match self {
            Self::WaitUntil { slot, .. } | Self::Produce { slot, .. } => *slot,
        }
    }
}

/// Spring `producer_plugin` production schedule for the pending block at Unix time `now_us` with
/// the head at `head_slot` and per-block effort `effort_us` ([`produce_block_cpu_effort_us`]).
///
/// The pending slot is [`calculate_pending_block_slot`]. Its block starts at
/// [`production_round_block_start_time_us`] (the first block of a round one interval before its
/// timestamp, every later block at the previous block's deadline) and stops taking candidate
/// transactions at [`calculate_producing_block_deadline_us`], so the last block of a round is
/// released `produce-block-offset-ms` before its timestamp.
///
/// Documented deviation: Spring waits for the start time only for the first block of a round
/// and otherwise starts the next block as soon as the previous one is done (early only when that
/// block was exhausted). This node packs only transactions already in the mempool when a block
/// starts, so it waits for the start time of every block. That keeps production from racing
/// ahead of the wall clock and keeps the signing lead bounded by
/// `block_interval + produce-block-offset-ms`; per-round throughput is unchanged.
pub fn plan_wall_clock_production(
    now_us: i64,
    head_slot: BlockSlot,
    timing: &TimingSpec,
    effort_us: i64,
) -> Result<ProductionPlan> {
    let slot = calculate_pending_block_slot(now_us, head_slot, timing);
    let start_us = production_round_block_start_time_us(timing, effort_us, slot)?;
    if now_us < start_us {
        return Ok(ProductionPlan::WaitUntil {
            slot,
            unix_us: start_us,
        });
    }
    Ok(ProductionPlan::Produce {
        slot,
        deadline_unix_us: start_us
            .checked_add(effort_us)
            .context("production deadline overflow")?,
    })
}

/// Resolves the scheduled producer account name at `slot` for a block extending `head`.
pub fn scheduled_producer_at(
    head: &SavannaBlockHeaderState,
    slot: BlockSlot,
    timing: &TimingSpec,
) -> Result<Name, FinalityError> {
    Ok(head.producer_for_block_at(slot, timing)?.producer_name)
}

/// Spring `def_allowed_clock_skew` (`net_plugin.cpp`, 15 s): a producer node rejects blocks whose
/// timestamp is this far ahead of its clock, and validated blocks of local producers beyond it
/// are never recorded as watermarks (PRR-041).
pub const ALLOWED_CLOCK_SKEW_US: i64 = 15_000_000;

/// Highest block signed so far (by this node or by another instance holding the same key) for
/// one local producer, the Rust form of Spring's `producer_watermarks` entry (PRR-041).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProducerWatermark {
    /// Highest signed block number (display only; never gates production, as in Spring
    /// Savanna, so production after a switch to a shorter branch with a better QC continues).
    pub block_num: u32,
    /// Highest signed block slot. No block at this slot or earlier is ever signed again.
    pub slot: BlockSlot,
    /// Highest Savanna fork-choice QC claim (`latest_qc_block_timestamp`) carried by a signed
    /// block. No block claiming an older QC is ever signed afterwards.
    pub qc_claim_slot: BlockSlot,
}

/// Why [`ProducerWatermarks::check`] refuses to sign a block.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WatermarkRefusal {
    /// The producer already signed a block at the target slot or later.
    Slot(ProducerWatermark),
    /// The producer already signed a block claiming a newer QC than the target block would.
    QcClaim(ProducerWatermark),
}

impl WatermarkRefusal {
    /// Watermark that refused the block.
    #[must_use]
    pub const fn watermark(&self) -> ProducerWatermark {
        match self {
            Self::Slot(wm) | Self::QcClaim(wm) => *wm,
        }
    }

    /// Metric label of the refusal reason.
    #[must_use]
    pub const fn metric_label(&self) -> &'static str {
        match self {
            Self::Slot(_) => "watermark",
            Self::QcClaim(_) => "qc_claim",
        }
    }
}

/// In-memory double-sign protection (Spring `block_timing_util::producer_watermarks`, PRR-041):
/// one [`ProducerWatermark`] per local producer, updated from every block it signs and every
/// validated block carrying its name. Bounded by the number of configured producer names,
/// because callers record only local producers.
#[derive(Debug, Default, Clone)]
pub struct ProducerWatermarks {
    by_producer: HashMap<Name, ProducerWatermark>,
}

impl ProducerWatermarks {
    /// Spring `consider_new_watermark`: merges every field with `max`. Returns `false` and
    /// leaves the map unchanged when `slot > max_slot` (a block too far in the future to be
    /// trusted as a watermark); own blocks pass `BlockSlot::new(u32::MAX)`.
    pub fn consider(
        &mut self,
        producer: Name,
        block_num: u32,
        slot: BlockSlot,
        qc_claim_slot: BlockSlot,
        max_slot: BlockSlot,
    ) -> bool {
        if slot > max_slot {
            return false;
        }
        self.by_producer
            .entry(producer)
            .and_modify(|wm| {
                wm.block_num = wm.block_num.max(block_num);
                wm.slot = wm.slot.max(slot);
                wm.qc_claim_slot = wm.qc_claim_slot.max(qc_claim_slot);
            })
            .or_insert(ProducerWatermark {
                block_num,
                slot,
                qc_claim_slot,
            });
        true
    }

    /// Current watermark of `producer`, if it signed anything this node has seen.
    #[must_use]
    pub fn get(&self, producer: Name) -> Option<ProducerWatermark> {
        self.by_producer.get(&producer).copied()
    }

    /// Check before signing a block for `producer` at `target_slot` whose fork-choice QC claim is
    /// `target_qc_claim_slot`. Refuses when the watermark slot is at or after the target (Spring
    /// `producer_plugin.cpp` "signed a block at the next block time or later") or the target
    /// would claim an older QC than a block already signed.
    pub fn check(
        &self,
        producer: Name,
        target_slot: BlockSlot,
        target_qc_claim_slot: BlockSlot,
    ) -> Result<(), WatermarkRefusal> {
        let Some(wm) = self.get(producer) else {
            return Ok(());
        };
        if wm.slot >= target_slot {
            return Err(WatermarkRefusal::Slot(wm));
        }
        if target_qc_claim_slot < wm.qc_claim_slot {
            return Err(WatermarkRefusal::QcClaim(wm));
        }
        Ok(())
    }

    /// Every watermark, sorted by producer name.
    #[must_use]
    pub fn entries(&self) -> Vec<(Name, ProducerWatermark)> {
        let mut out: Vec<(Name, ProducerWatermark)> =
            self.by_producer.iter().map(|(p, wm)| (*p, *wm)).collect();
        out.sort_by_key(|(p, _)| p.as_u64());
        out
    }
}

/// Highest slot this node could have signed before Unix time `now_us` (PRR-041 restart
/// ceiling). A block for slot `s` is signed no earlier than `ts(s) - lead`, with
/// `lead < block_interval + produce_block_offset`, so every slot signed before `now_us` is at
/// most `slot(now_us + block_interval + produce_block_offset)`.
#[must_use]
pub fn signed_slot_ceiling(
    now_us: i64,
    timing: &TimingSpec,
    produce_block_offset_us: i64,
) -> BlockSlot {
    let interval_us = i64::try_from(timing.block_interval_ms)
        .unwrap_or(i64::MAX)
        .saturating_mul(1_000);
    unix_us_to_slot(
        now_us
            .saturating_add(interval_us)
            .saturating_add(produce_block_offset_us.max(0)),
        timing,
    )
}

/// Spring `produce-block-offset-ms` used by the production schedule, in microseconds: the
/// lead [`signed_slot_ceiling`] allows on top of one block interval (PRR-041, PRR-043).
#[must_use]
pub const fn default_produce_block_offset_us() -> i64 {
    DEFAULT_PRODUCE_BLOCK_OFFSET_MS as i64 * 1_000
}

/// Spring `net_plugin` `block_from_the_future` check for producer nodes: `true` when a block at
/// Unix time `block_timestamp_us` is not before `now_us + ALLOWED_CLOCK_SKEW_US`.
#[must_use]
pub const fn is_block_from_the_future(block_timestamp_us: i64, now_us: i64) -> bool {
    block_timestamp_us >= now_us.saturating_add(ALLOWED_CLOCK_SKEW_US)
}

/// Spring `config::default_production_pause_vote_timeout_ms` (6 s), the default of
/// `production-pause-vote-timeout-ms` for `antelope-node run`.
pub const DEFAULT_PRODUCTION_PAUSE_VOTE_TIMEOUT_MS: u32 = 6_000;

/// Spring `production_pause_vote_tracker` default block acceptance tolerance (1 s): a block
/// received less than this after the latest vote counts as received before it, because a vote
/// can be signaled before its block.
pub const PRODUCTION_PAUSE_BLOCK_ACCEPTANCE_TOLERANCE_US: i64 = 1_000_000;

/// Which votes [`ProductionPauseVoteTracker`] checks (Spring
/// `implicit_production_pause_vote_tracker::vote_track_mode`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VoteTrackMode {
    /// Disabled by configuration (timeout `0`) or because no producer is configured.
    Disabled,
    /// Enabled, but no Savanna block was accepted yet to pick the votes to check.
    Inactive,
    /// The finalizer policies hold only other finalizers.
    OnlyOtherVotes,
    /// The finalizer policies hold only finalizers named after configured producers.
    OnlyProducerVotes,
    /// The finalizer policies hold both.
    AllVotes,
}

/// Why [`ProductionPauseVoteTracker`] pauses production (Spring `pause_status::pause_reason`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VotePauseReason {
    /// No recent vote from other finalizers.
    OldOtherVote,
    /// No recent vote from the finalizers of the configured producers.
    OldProducerVote,
    /// No recent vote from either.
    OldVotes,
}

/// Latest vote and, when later, the earliest block received after it (Unix microseconds) for
/// one class of finalizers (Spring `pause_status::received_times`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct VoteReceivedTimes {
    /// Receive time of the latest recorded vote (`0` = none yet).
    pub latest_vote_us: i64,
    /// Earliest block received after that vote, older than the timeout (the pause cause).
    pub conflict_block_us: Option<i64>,
}

/// A pause decision of [`ProductionPauseVoteTracker::check_pause_status`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VotePauseStatus {
    /// Why production pauses.
    pub reason: VotePauseReason,
    /// Votes from finalizers that are not configured producers.
    pub other: VoteReceivedTimes,
    /// Votes from finalizers named after configured producers.
    pub producer: VoteReceivedTimes,
}

/// Spring `production_pause_vote_tracker::vote_timing` on the chain writer thread.
#[derive(Debug, Clone, Copy, Default)]
struct VoteTiming {
    latest_vote_us: i64,
    first_block_after_vote_us: i64,
}

impl VoteTiming {
    fn record_vote(&mut self, received_us: i64) -> bool {
        if received_us <= self.latest_vote_us {
            return false;
        }
        self.latest_vote_us = received_us;
        true
    }

    fn record_block(
        &mut self,
        received_us: i64,
        block_timestamp_us: i64,
        tolerance_us: i64,
    ) -> bool {
        // A block counts as received no later than its timestamp: finalizers do not vote on a
        // late block (monotony check), so a late block must not open a pause window by itself.
        let received = received_us.min(block_timestamp_us);
        if received.saturating_sub(tolerance_us) <= self.latest_vote_us {
            return false;
        }
        let first = self.first_block_after_vote_us;
        if self.latest_vote_us < first && first <= received {
            return false;
        }
        self.first_block_after_vote_us = received;
        true
    }

    fn status(&self, threshold_us: i64) -> VoteReceivedTimes {
        let conflict = (self.latest_vote_us < self.first_block_after_vote_us
            && self.first_block_after_vote_us < threshold_us)
            .then_some(self.first_block_after_vote_us);
        VoteReceivedTimes {
            latest_vote_us: self.latest_vote_us,
            conflict_block_us: conflict,
        }
    }
}

/// Spring `production-pause-vote-timeout-ms` (`implicit_production_pause_vote_tracker` and
/// `production_pause_vote_tracker`), owned by the chain writer.
///
/// Every validated vote is recorded at its receive time as a vote from a configured producer's
/// finalizer (finalizer authority description equal to a configured producer name) or from
/// another finalizer. Every accepted block is recorded at `min(receive time, block timestamp)`.
/// Production pauses while a block was received after the latest vote of a checked class and
/// that block is older than the timeout, so a producer partitioned from the finalizers stops
/// extending a branch nobody votes on. Which classes are checked follows the head's finalizer
/// policies ([`Self::update_active_finalizers`]). A validated vote, or an explicit resume
/// ([`Self::force_unpause`]), lifts the pause.
#[derive(Debug, Clone)]
pub struct ProductionPauseVoteTracker {
    mode: VoteTrackMode,
    producers: HashSet<Name>,
    timeout_us: i64,
    tolerance_us: i64,
    other: VoteTiming,
    producer: VoteTiming,
}

impl ProductionPauseVoteTracker {
    /// A tracker for the configured `producers` with `timeout_ms` (`0` or no producer
    /// disables it, as in Spring `init`).
    #[must_use]
    pub fn new(producers: &HashSet<Name>, timeout_ms: u32) -> Self {
        let mode = if producers.is_empty() || timeout_ms == 0 {
            VoteTrackMode::Disabled
        } else {
            VoteTrackMode::Inactive
        };
        Self {
            mode,
            producers: producers.clone(),
            timeout_us: i64::from(timeout_ms).saturating_mul(1_000),
            tolerance_us: PRODUCTION_PAUSE_BLOCK_ACCEPTANCE_TOLERANCE_US,
            other: VoteTiming::default(),
            producer: VoteTiming::default(),
        }
    }

    /// Current vote tracking mode.
    #[must_use]
    pub const fn mode(&self) -> VoteTrackMode {
        self.mode
    }

    const fn is_active(&self) -> bool {
        !matches!(self.mode, VoteTrackMode::Disabled | VoteTrackMode::Inactive)
    }

    /// Spring `name` conversion of a finalizer description without validation
    /// (`to_account_name_safe`): longer than 12 characters gives the empty name.
    fn description_to_name(description: &str) -> Name {
        if description.len() > 12 {
            return Name::EMPTY;
        }
        Name::from_raw(Name::encode_unchecked(description))
    }

    /// Spring `update_active_finalizers`, run for every accepted Savanna block with the head's
    /// active and pending finalizer policies. A mode change lifts any pause.
    pub fn update_active_finalizers(
        &mut self,
        active: &antelope_finality::FinalizerPolicy,
        pending: Option<&antelope_finality::FinalizerPolicy>,
    ) {
        if self.mode == VoteTrackMode::Disabled {
            return;
        }
        let mut has_producer = false;
        let mut has_other = false;
        for policy in std::iter::once(active).chain(pending) {
            for f in &policy.finalizers {
                if self
                    .producers
                    .contains(&Self::description_to_name(&f.description))
                {
                    has_producer = true;
                } else {
                    has_other = true;
                }
            }
            if has_producer && has_other {
                break;
            }
        }
        let mode = match (has_producer, has_other) {
            (true, false) => VoteTrackMode::OnlyProducerVotes,
            (false, true) => VoteTrackMode::OnlyOtherVotes,
            _ => VoteTrackMode::AllVotes,
        };
        if mode != self.mode {
            self.mode = mode;
            self.force_unpause();
        }
    }

    /// Spring `on_vote` for a validated vote received at `now_us` from the finalizer whose
    /// authority description is `description` (from the voted block's active policy, else its
    /// pending policy). A description that is not a valid name counts for both classes, as in
    /// Spring (a core contract that does not name finalizers after producers).
    pub fn on_vote(&mut self, now_us: i64, description: &str) {
        if !self.is_active() {
            return;
        }
        let name = Self::description_to_name(description);
        if name.is_empty() {
            self.producer.record_vote(now_us);
            self.other.record_vote(now_us);
        } else if self.producers.contains(&name) {
            self.producer.record_vote(now_us);
        } else {
            self.other.record_vote(now_us);
        }
    }

    /// Spring `record_received_block`: a block accepted at `now_us` with timestamp
    /// `block_timestamp_us`.
    pub fn record_received_block(&mut self, now_us: i64, block_timestamp_us: i64) {
        if !self.is_active() {
            return;
        }
        self.other
            .record_block(now_us, block_timestamp_us, self.tolerance_us);
        self.producer
            .record_block(now_us, block_timestamp_us, self.tolerance_us);
    }

    /// Spring `force_unpause` (on an explicit resume): forgets the blocks received since the
    /// latest votes, so production continues until the timeout elapses again.
    pub fn force_unpause(&mut self) {
        self.other.first_block_after_vote_us = 0;
        self.producer.first_block_after_vote_us = 0;
    }

    /// Spring `check_pause_status` at `now_us`: `Some` when production must pause.
    #[must_use]
    pub fn check_pause_status(&self, now_us: i64) -> Option<VotePauseStatus> {
        let (check_other, check_producer) = match self.mode {
            VoteTrackMode::Disabled | VoteTrackMode::Inactive => return None,
            VoteTrackMode::OnlyOtherVotes => (true, false),
            VoteTrackMode::OnlyProducerVotes => (false, true),
            VoteTrackMode::AllVotes => (true, true),
        };
        let threshold_us = now_us.saturating_sub(self.timeout_us);
        let other = if check_other {
            self.other.status(threshold_us)
        } else {
            VoteReceivedTimes::default()
        };
        let producer = if check_producer {
            self.producer.status(threshold_us)
        } else {
            VoteReceivedTimes::default()
        };
        let reason = match (
            other.conflict_block_us.is_some(),
            producer.conflict_block_us.is_some(),
        ) {
            (false, false) => return None,
            (true, false) => VotePauseReason::OldOtherVote,
            (false, true) => VotePauseReason::OldProducerVote,
            (true, true) => VotePauseReason::OldVotes,
        };
        Some(VotePauseStatus {
            reason,
            other,
            producer,
        })
    }
}

/// Default minimum quiet window (seconds before this node's next scheduled round)
/// required for `/v1/producer/drain` to trigger an immediate graceful exit.
pub const DEFAULT_DRAIN_MIN_QUIET_SECONDS: u32 = 10;

/// Lifecycle state of a graceful producer drain request.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProducerDrainState {
    /// Normal operation — no graceful drain has been requested.
    #[default]
    Idle,
    /// Drain armed — continuing normal production & BLS voting until the active (or
    /// imminent) locally-owned round finishes cleanly.
    Armed,
    /// Safe quiet window reached — production and local BLS voting paused; node is
    /// flushing `fork_db`, `BlockLog`, `safety.dat`, and MDBX and exiting cleanly.
    Exiting,
}

/// Request body for `POST /v1/producer/drain`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProducerDrainRequest {
    /// Minimum quiet window (in seconds before our next round) required to exit immediately.
    /// Defaults to [`DEFAULT_DRAIN_MIN_QUIET_SECONDS`] (`10`).
    #[serde(default)]
    pub min_quiet_seconds: Option<u32>,
    /// When `true`, disarms an [`ProducerDrainState::Armed`] drain before shutdown starts.
    #[serde(default)]
    pub cancel: bool,
}

/// Computed schedule position relative to a set of locally configured `producer_names`.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct ProducerScheduleWindow {
    /// `true` iff any configured local producer owns `now_slot`.
    pub in_own_round: bool,
    /// Inclusive number of slots remaining in the active round when `in_own_round == true` (`0` otherwise).
    pub remaining_round_slots: u32,
    /// Slots until the next locally-owned round begins (`Some(0)` while `in_own_round == true`;
    /// `None` if none of `producer_names` appears in the active proposer schedule).
    pub slots_until_own_round: Option<u32>,
    /// Wall-clock seconds until the next locally-owned round begins.
    pub seconds_until_own_round: Option<f64>,
}

/// Telemetry & control status returned by `/v1/producer/drain` and `/v1/producer/drain_status`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProducerDrainStatus {
    /// Current drain lifecycle state (`"idle"`, `"armed"`, or `"exiting"`).
    pub state: ProducerDrainState,
    /// Whether block production is currently paused.
    pub producer_paused: bool,
    /// Whether local Savanna BLS finalizer voting is currently paused.
    pub finalizer_paused: bool,
    /// Whether any configured local producer owns the pending block slot (Spring's pending
    /// block time, `max(wall-clock slot, head slot) + 1`), so a round counts from its production
    /// start, one block interval before its first timestamp.
    pub in_own_round: bool,
    /// Inclusive remaining slots in the active round when `in_own_round == true`.
    pub remaining_round_slots: u32,
    /// Slots until the next locally-owned round starts (`0` when `in_own_round == true`;
    /// `None` if this node is not in the active producer schedule).
    pub slots_until_own_round: Option<u32>,
    /// Wall-clock seconds until the next locally-owned round starts.
    pub seconds_until_own_round: Option<f64>,
    /// Active minimum quiet window (seconds) configured for graceful drain.
    pub min_quiet_seconds: u32,
    /// Current canonical head block number.
    pub head_block_num: u32,
    /// Current finalized Last Irreversible Block (LIB) number.
    pub lib_block_num: u32,
    /// Set while an `armed` drain was ready to exit but is held back because a vote round that
    /// started before the finalizer pause is still running (PRR-069, PRR-067): production and
    /// local voting stay paused; repeat the drain request once the round ended, or cancel.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_waiting: Option<String>,
}

/// Converts a minimum quiet window in seconds into whole block slots (rounded up).
#[must_use]
pub fn min_quiet_slots(min_quiet_seconds: u32, timing: &TimingSpec) -> u32 {
    let ms = u64::from(min_quiet_seconds).saturating_mul(1_000);
    let interval = timing.block_interval_ms.max(1);
    u32::try_from(ms.div_ceil(interval)).unwrap_or(u32::MAX)
}

/// Evaluates whether the node is currently in a safe quiet window to exit immediately
/// without risking missed blocks in an active or imminent locally-owned round.
#[must_use]
pub fn is_safe_to_drain_now(
    producer_paused: bool,
    window: &ProducerScheduleWindow,
    min_quiet_seconds: u32,
    timing: &TimingSpec,
) -> bool {
    if producer_paused {
        return true;
    }
    if window.in_own_round {
        return false;
    }
    let required = min_quiet_slots(min_quiet_seconds, timing);
    window.slots_until_own_round.is_none_or(|s| s >= required)
}

/// Computes the node's position within the active Savanna proposer schedule at `now_slot`.
#[must_use]
pub fn compute_producer_window(
    header_state: &SavannaBlockHeaderState,
    producer_names: &HashSet<Name>,
    now_slot: BlockSlot,
    timing: &TimingSpec,
) -> ProducerScheduleWindow {
    if producer_names.is_empty() || timing.blocks_per_round == 0 {
        return ProducerScheduleWindow {
            in_own_round: false,
            remaining_round_slots: 0,
            slots_until_own_round: None,
            seconds_until_own_round: None,
        };
    }

    let bpr = timing.blocks_per_round;
    // `producer_for_block_at` enforces Savanna's strict-increasing-slot rule (`slot > head.timestamp`).
    // When `now_slot == head.timestamp` (a block was just produced in the current 200ms slot),
    // the next slot that can actually be produced on top of `header_state` is `head.timestamp + 1`.
    let min_next_slot = header_state.header().timestamp.as_u32().saturating_add(1);
    let eval_slot = BlockSlot::new(now_slot.as_u32().max(min_next_slot));
    let offset_in_round = eval_slot.as_u32() % bpr;
    if let Ok(cur_prod) = scheduled_producer_at(header_state, eval_slot, timing)
        && producer_names.contains(&cur_prod)
    {
        return ProducerScheduleWindow {
            in_own_round: true,
            remaining_round_slots: bpr.saturating_sub(offset_in_round),
            slots_until_own_round: Some(0),
            seconds_until_own_round: Some(0.0),
        };
    }

    let num_proposers = header_state
        .active_proposer_policy()
        .proposer_schedule
        .producers
        .len();
    if num_proposers == 0 {
        return ProducerScheduleWindow {
            in_own_round: false,
            remaining_round_slots: 0,
            slots_until_own_round: None,
            seconds_until_own_round: None,
        };
    }

    let first_next_round = eval_slot.as_u32().saturating_add(bpr - offset_in_round);
    for round_idx in 0..num_proposers {
        let probe_raw = first_next_round.saturating_add((round_idx as u32).saturating_mul(bpr));
        let probe = BlockSlot::new(probe_raw);
        if let Ok(prod) = scheduled_producer_at(header_state, probe, timing)
            && producer_names.contains(&prod)
        {
            let slots = probe_raw.saturating_sub(eval_slot.as_u32());
            let secs = (f64::from(slots) * (timing.block_interval_ms as f64)) / 1_000.0;
            return ProducerScheduleWindow {
                in_own_round: false,
                remaining_round_slots: 0,
                slots_until_own_round: Some(slots),
                seconds_until_own_round: Some(secs),
            };
        }
    }

    ProducerScheduleWindow {
        in_own_round: false,
        remaining_round_slots: 0,
        slots_until_own_round: None,
        seconds_until_own_round: None,
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::collections::BTreeSet;
    use std::str::FromStr;

    use antelope_crypto::PrivateKey;
    use antelope_finality::{
        FinalizerAuthority, FinalizerPolicy, NextHeaderBuildInput, bls_sign_vote,
    };
    use antelope_primitives::{
        Action, BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, CompressionType,
        FinalityExtension, FinalityLeafNode, HeaderExtension, IncrementalMerkleTree, KeyWeight,
        PermissionLevel, ProducerAuthority, ProducerAuthoritySchedule, SignedBlockHeader,
        SignedTransaction, Transaction, TransactionHeader, VarUint32, WirePublicKey,
    };
    use tempfile::TempDir;

    use super::*;

    #[test]
    fn prr012_runtime_options_accept_negative_unlimited_and_reject_zero_max_trx_time() {
        let t = prr012_timing();
        let mut opts = ProducerRuntimeOptions::default();
        let set = |v| ProducerRuntimeOptionsUpdate {
            max_transaction_time: Some(v),
            ..ProducerRuntimeOptionsUpdate::default()
        };
        // Spring: a negative max-transaction-time means unlimited.
        opts.apply_update(&set(-1), &t).expect("-1 is unlimited");
        assert_eq!(opts.max_transaction_time, -1);
        opts.apply_update(&set(100), &t).expect("positive value");
        assert_eq!(opts.max_transaction_time, 100);
        assert!(opts.apply_update(&set(0), &t).is_err());
        assert_eq!(
            opts.max_transaction_time, 100,
            "rejected update leaves value"
        );
    }

    fn prr012_timing() -> TimingSpec {
        TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        }
    }

    #[test]
    fn prr012_rejected_runtime_options_update_is_atomic() {
        let t = prr012_timing();
        let mut opts = ProducerRuntimeOptions {
            max_transaction_time: 250,
            ..ProducerRuntimeOptions::default()
        };
        let before = opts.clone();
        // A valid `max_transaction_time` paired with an invalid later field must not be
        // half-applied: the whole update is rejected and nothing changes.
        for bad in [
            ProducerRuntimeOptionsUpdate {
                max_transaction_time: Some(500),
                cpu_effort_percent: Some(0),
                ..ProducerRuntimeOptionsUpdate::default()
            },
            ProducerRuntimeOptionsUpdate {
                max_transaction_time: Some(-1),
                produce_time_offset_us: Some(-10),
                last_block_cpu_effort_percent: Some(101),
                ..ProducerRuntimeOptionsUpdate::default()
            },
            ProducerRuntimeOptionsUpdate {
                max_transaction_time: Some(500),
                max_scheduled_transaction_time_per_block_ms: Some(-1),
                ..ProducerRuntimeOptionsUpdate::default()
            },
        ] {
            assert!(
                opts.apply_update(&bad, &t).is_err(),
                "{bad:?} must be rejected"
            );
            assert_eq!(
                opts, before,
                "rejected update {bad:?} must not change options"
            );
        }
    }

    fn mk_dummy_packed_tx(exp_sec: u32, salt: u8) -> PackedTransaction {
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: 1,
                ref_block_prefix: u32::from(salt),
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: "alice".parse().unwrap(),
                name: "ping".parse().unwrap(),
                authorization: vec![PermissionLevel {
                    actor: "alice".parse().unwrap(),
                    permission: "active".parse().unwrap(),
                }],
                data: vec![salt; 16],
            }],
            transaction_extensions: Vec::new(),
        };
        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: Vec::new(),
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap()
    }

    /// `account::action` by `actor`, unsigned (the pool does not check signatures).
    fn mk_action_tx(
        exp_sec: u32,
        salt: u8,
        account: &str,
        action: &str,
        actor: &str,
    ) -> PackedTransaction {
        mk_action_tx_u32(exp_sec, u32::from(salt), account, action, actor)
    }

    fn mk_action_tx_u32(
        exp_sec: u32,
        salt: u32,
        account: &str,
        action: &str,
        actor: &str,
    ) -> PackedTransaction {
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: 1,
                ref_block_prefix: salt,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: account.parse().unwrap(),
                name: action.parse().unwrap(),
                authorization: vec![PermissionLevel {
                    actor: actor.parse().unwrap(),
                    permission: "active".parse().unwrap(),
                }],
                data: salt.to_le_bytes().to_vec(),
            }],
            transaction_extensions: Vec::new(),
        };
        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: Vec::new(),
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap()
    }

    fn trx_id_of(packed: &PackedTransaction) -> Checksum256 {
        packed.unpack_transaction().unwrap().id().unwrap()
    }

    fn cancel_rules() -> crate::priority_lane::ActiveRules {
        use crate::priority_lane::{PriorityRule, PriorityRuleSet};

        let rule = PriorityRule {
            id: 1,
            actor: Name::EMPTY,
            contract: "dex.contract".parse().unwrap(),
            action: "cancelorder".parse().unwrap(),
            priority: 10,
            until_block: 0,
            flags: 0,
        };
        PriorityRuleSet::from_table(
            antelope_chain::FixedSizeRows::Rows(vec![(1, rule.encode())]),
            256,
        )
        .unwrap()
        .in_force(7)
    }

    #[test]
    fn priority_lane_snapshot_lifts_matching_trxs_and_keeps_the_rest_fifo() {
        let rules = cancel_rules();
        let mut pool = PendingTrxPool::new(16, 1024 * 1024);
        // Queued before tracking starts, as in a pool handed over from the legacy writer: it
        // gets its shape too and holds carol's later lifted cancel back.
        let early_c = mk_action_tx(200, 1, "eosio.token", "transfer", "carol");
        pool.insert(early_c.clone(), 50).unwrap();
        pool.track_trx_shapes();
        let fifo_a = mk_action_tx(200, 2, "dex.contract", "postonly", "alice");
        let lifted_b = mk_action_tx(200, 3, "dex.contract", "cancelorder", "bob");
        // alice's cancel arrived after her own FIFO trx: it may not pass it.
        let held_a = mk_action_tx(200, 4, "dex.contract", "cancelorder", "alice");
        let held_c = mk_action_tx(200, 5, "dex.contract", "cancelorder", "carol");
        for packed in [&fifo_a, &lifted_b, &held_a, &held_c] {
            pool.insert((*packed).clone(), 50).unwrap();
        }
        let ids = |cands: &[PackedTransaction]| -> Vec<Checksum256> {
            cands.iter().map(trx_id_of).collect()
        };

        let snap = pool.snapshot_candidates_with_priority_lane(16, 16, 50, &rules, 16);
        assert_eq!(snap.lane_len, 1);
        assert_eq!(
            ids(&snap.candidates.0),
            [&lifted_b, &early_c, &fifo_a, &held_a, &held_c].map(trx_id_of)
        );
        assert_eq!(snap.arrival, vec![3, 1, 2, 4, 5]);
        assert!(snap.candidates.1.is_empty());
        assert_eq!(snap.candidates.2.len(), snap.candidates.0.len());

        // The FIFO window is counted apart from the lane.
        let snap = pool.snapshot_candidates_with_priority_lane(16, 1, 50, &rules, 16);
        assert_eq!(snap.lane_len, 1);
        assert_eq!(
            ids(&snap.candidates.0),
            [&lifted_b, &early_c].map(trx_id_of)
        );

        // No rule in force: plain FIFO, no lane.
        let snap = pool.snapshot_candidates_with_priority_lane(
            16,
            16,
            50,
            &crate::priority_lane::ActiveRules::default(),
            16,
        );
        assert_eq!(snap.lane_len, 0);
        assert_eq!(
            ids(&snap.candidates.0),
            [&early_c, &fifo_a, &lifted_b, &held_a, &held_c].map(trx_id_of)
        );

        // Stopped by the lane once: FIFO from then on, block after block, while it waits in
        // the pool. Other transactions are not affected.
        let lifted_d = mk_action_tx(200, 6, "dex.contract", "cancelorder", "dave");
        pool.insert(lifted_d.clone(), 50).unwrap();
        pool.mark_lane_stopped(&[trx_id_of(&lifted_b)]);
        for _ in 0..3 {
            let snap = pool.snapshot_candidates_with_priority_lane(16, 16, 50, &rules, 16);
            assert_eq!(snap.lane_len, 1);
            assert_eq!(trx_id_of(&snap.candidates.0[0]), trx_id_of(&lifted_d));
            assert!(
                snap.candidates.0[1..]
                    .iter()
                    .any(|c| trx_id_of(c) == trx_id_of(&lifted_b))
            );
        }
    }

    #[test]
    fn a_lifted_backlog_never_crowds_fifo_out_of_the_block() {
        let rules = cancel_rules();
        let mut pool = PendingTrxPool::new(4_096, 64 * 1024 * 1024);
        pool.track_trx_shapes();
        let accounts: Vec<String> = (0..40u8)
            .map(|i| format!("acct{}{}", (b'a' + i / 5) as char, (b'1' + i % 5) as char))
            .collect();
        // 40 accounts x 16 lifted cancels = 640 lifted transactions, then FIFO ones.
        let mut salt = 0u32;
        for _ in 0..16 {
            for account in &accounts {
                salt += 1;
                pool.insert(
                    mk_action_tx_u32(200, salt, "dex.contract", "cancelorder", account),
                    50,
                )
                .unwrap();
            }
        }
        let fifo: Vec<PackedTransaction> = (0..8)
            .map(|i| mk_action_tx_u32(200, 10_000 + i, "eosio.token", "transfer", "bob"))
            .collect();
        for packed in &fifo {
            pool.insert(packed.clone(), 50).unwrap();
        }
        let snap = pool.snapshot_candidates_with_priority_lane(256, 512, 50, &rules, 16);
        assert_eq!(snap.lane_len, 256);
        // Every FIFO transaction is offered, behind the 384 lifted ones the lane left out.
        let offered: std::collections::HashSet<Checksum256> =
            snap.candidates.0.iter().map(trx_id_of).collect();
        assert_eq!(snap.candidates.0.len(), 256 + 384 + 8);
        for packed in &fifo {
            assert!(offered.contains(&trx_id_of(packed)));
        }
        // FIFO candidates are in arrival order.
        assert!(snap.arrival[256..].windows(2).all(|w| w[0] < w[1]));
    }

    #[test]
    fn mempool_dedups_prunes_expired_enforces_cap_and_marks_included() {
        let mut pool = PendingTrxPool::new(2, 1024 * 1024);
        let t1 = mk_dummy_packed_tx(100, 1);
        let t2 = mk_dummy_packed_tx(200, 2);
        let t3 = mk_dummy_packed_tx(200, 3);
        let expired = mk_dummy_packed_tx(50, 4);

        assert!(pool.insert(expired, 50).is_err());
        let id1 = pool.insert(t1.clone(), 50).unwrap().expect("queued t1");
        assert_eq!(pool.insert(t1, 50).unwrap(), None); // duplicate ignored
        let id2 = pool.insert(t2, 50).unwrap().expect("queued t2");
        assert!(pool.insert(t3.clone(), 50).is_err()); // capacity 2 reached
        assert!(pool.lacks_room_for(&t3, 50));

        // Prune at t=100 evicts t1 and frees a slot for t3.
        let cands = pool.snapshot_candidates(10, 100);
        assert_eq!(cands.len(), 1);
        assert_eq!(pool.len(), 1);
        assert!(!pool.lacks_room_for(&t3, 100));
        let id3 = pool.insert(t3, 100).unwrap().expect("queued t3");
        assert_eq!(pool.len(), 2);

        // Mark id2 included -> evicted AND re-inserting duplicate is suppressed.
        pool.mark_included(&[id2]);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.insert(mk_dummy_packed_tx(200, 2), 100).unwrap(), None);

        pool.evict_permanent(&[id1, id3]);
        assert!(pool.is_empty());
        assert_eq!(pool.total_bytes(), 0);
    }

    #[test]
    fn mempool_reports_lack_of_room_exactly_when_an_insert_would_be_refused() {
        // Byte budget: the answer agrees with the insert for every transaction until the
        // pool is full, and prunes expired transactions first as the insert does.
        let mut pool = PendingTrxPool::new(1_000, 1024);
        let mut queued = 0u8;
        loop {
            let tx = mk_dummy_packed_tx(200, 100 + queued);
            if pool.lacks_room_for(&tx, 50) {
                assert!(pool.insert(tx, 50).is_err());
                break;
            }
            pool.insert(tx, 50).unwrap().expect("queued");
            queued += 1;
            assert!(queued < 100, "the byte budget is reached first");
        }
        assert!(queued > 0);
        let late = mk_dummy_packed_tx(400, 7);
        assert!(pool.lacks_room_for(&late, 50));
        assert!(!pool.lacks_room_for(&late, 200), "expired ones made room");
        assert!(pool.is_empty());
    }

    #[test]
    fn mempool_skips_only_a_prune_that_can_find_nothing() {
        let mut pool = PendingTrxPool::new(10, 1024 * 1024);
        pool.insert(mk_dummy_packed_tx(150, 1), 100).unwrap();
        assert_eq!(pool.prune_expired(100), 0);
        assert_eq!(pool.prune_expired(100), 0);
        // The head went back, and a transaction that expires before the earlier prune time
        // was queued. A prune at that earlier time must not be skipped.
        pool.insert(mk_dummy_packed_tx(95, 2), 90).unwrap();
        assert_eq!(pool.prune_expired(100), 1);
        assert_eq!(pool.prune_expired(100), 0);
        assert_eq!(pool.len(), 1);
        assert_eq!(pool.prune_expired(150), 1);
        assert!(pool.is_empty());
        assert_eq!(pool.total_bytes(), 0);
    }

    fn mk_dummy_packed_tx_u32(exp_sec: u32, salt: u32) -> PackedTransaction {
        let trx = Transaction {
            header: TransactionHeader {
                expiration: exp_sec,
                ref_block_num: 1,
                ref_block_prefix: salt,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: Vec::new(),
            actions: vec![Action {
                account: "alice".parse().unwrap(),
                name: "ping".parse().unwrap(),
                authorization: vec![PermissionLevel {
                    actor: "alice".parse().unwrap(),
                    permission: "active".parse().unwrap(),
                }],
                data: salt.to_le_bytes().repeat(4),
            }],
            transaction_extensions: Vec::new(),
        };
        PackedTransaction::from_signed_transaction(
            &SignedTransaction {
                transaction: trx,
                signatures: Vec::new(),
                context_free_data: Vec::new(),
            },
            CompressionType::None,
        )
        .unwrap()
    }

    #[test]
    fn mempool_by_id_shrinks_after_burst_drain_with_hysteresis_and_preserves_fifo_and_caps() {
        let mut pool = PendingTrxPool::default();

        // 1. Burst to full default cap (4,096 concurrent pending transactions).
        let mut burst_ids = Vec::with_capacity(DEFAULT_MAX_MEMPOOL_TRXS);
        for i in 0..DEFAULT_MAX_MEMPOOL_TRXS {
            let id = pool
                .insert(mk_dummy_packed_tx_u32(1_000, i as u32 + 1), 100)
                .unwrap()
                .expect("queued");
            burst_ids.push(id);
        }
        // Cap enforcement must remain exact at `DEFAULT_MAX_MEMPOOL_TRXS`.
        assert!(
            pool.insert(mk_dummy_packed_tx_u32(1_000, 999_999), 100)
                .is_err()
        );
        let peak_cap = pool.by_id_capacity();
        let peak_bytes = pool.by_id_allocated_bytes();
        assert!(peak_cap > MEMPOOL_SHRINK_HIGH_WATER);

        // Drain via block inclusion (non-empty block -> must NOT tick quiet dwell or shrink).
        pool.mark_included(&burst_ids);
        assert!(pool.is_empty());
        assert_eq!(pool.total_bytes(), 0);
        assert_eq!(pool.by_id_shrink_count, 0);
        assert!(pool.by_id_capacity() > peak_cap / 2);

        // Repeated `prune_expired` and `evict_permanent` calls must NOT tick quiet dwell either.
        for step in 0u32..(MEMPOOL_SHRINK_QUIET_TICKS * 2) {
            let id = pool
                .insert(mk_dummy_packed_tx_u32(200 + step, 70_000 + step), 100)
                .unwrap()
                .expect("queued");
            if step % 2 == 0 {
                assert_eq!(pool.evict_permanent(&[id]), 1);
            } else {
                assert_eq!(pool.prune_expired(200 + step), 1);
            }
        }
        assert_eq!(pool.by_id_shrink_count, 0);
        assert!(pool.by_id_capacity() > MEMPOOL_SHRINK_HIGH_WATER);
        let epoch_after_drain = pool.eviction_epoch();

        // 2. Adversarial alternating burst/quiet pattern must NOT trigger per-block shrink churn,
        //    and empty `mark_included(&[])` ticks must NOT bump `eviction_epoch`.
        for round in 0..3u32 {
            for _ in 0..(MEMPOOL_SHRINK_QUIET_TICKS - 2) {
                pool.mark_included(&[]);
            }
            assert_eq!(pool.eviction_epoch(), epoch_after_drain + u64::from(round));
            assert_eq!(pool.by_id_shrink_count, 0);
            assert!(pool.by_id_capacity() > MEMPOOL_SHRINK_HIGH_WATER);

            let mut round_ids = Vec::new();
            for j in 0..(MEMPOOL_SHRINK_STEADY_FLOOR as u32 + 8) {
                let id = pool
                    .insert(
                        mk_dummy_packed_tx_u32(1_000, 100_000 + round * 1_000 + j),
                        100,
                    )
                    .unwrap()
                    .expect("queued");
                round_ids.push(id);
            }
            pool.mark_included(&round_ids);
        }
        assert_eq!(pool.by_id_shrink_count, 0);
        assert!(pool.by_id_capacity() > MEMPOOL_SHRINK_HIGH_WATER);

        // 3. After `MEMPOOL_SHRINK_QUIET_TICKS` consecutive quiet blocks, `by_id` shrinks cleanly.
        for _ in 0..MEMPOOL_SHRINK_QUIET_TICKS {
            pool.mark_included(&[]);
        }
        assert_eq!(pool.by_id_shrink_count, 1);
        let shrunk_cap = pool.by_id_capacity();
        let shrunk_bytes = pool.by_id_allocated_bytes();
        assert!(shrunk_cap < peak_cap);
        assert!(shrunk_cap <= MEMPOOL_SHRINK_HIGH_WATER);
        assert!(shrunk_bytes < peak_bytes / 4);

        // 4. Steady traffic below high-water never shrinks on every block and preserves FIFO order.
        let mut expected_fifo_ids = Vec::new();
        for j in 0..16u32 {
            let id = pool
                .insert(mk_dummy_packed_tx_u32(2_000, 500_000 + j), 100)
                .unwrap()
                .expect("queued");
            expected_fifo_ids.push(id);
        }
        let (cands, _) = pool.snapshot_candidates_with_ids_pre_recovered_and_lanes(16, 100);
        let actual_fifo_ids: Vec<Checksum256> = cands.iter().map(|(id, _, _, _)| *id).collect();
        assert_eq!(actual_fifo_ids, expected_fifo_ids);
        pool.mark_included(&expected_fifo_ids);
        for _ in 0..(MEMPOOL_SHRINK_QUIET_TICKS * 2) {
            let id = pool
                .insert(
                    mk_dummy_packed_tx_u32(2_000, 600_000 + pool.eviction_epoch() as u32),
                    100,
                )
                .unwrap()
                .expect("queued");
            pool.mark_included(&[id]);
            assert_eq!(pool.by_id_shrink_count, 1);
            assert!(pool.by_id_capacity() <= MEMPOOL_SHRINK_HIGH_WATER);
        }
    }

    pub(crate) fn build_genesis_state() -> (
        SavannaBlockHeaderState,
        SavannaValidState,
        Vec<BlsSecretKey>,
        PrivateKey,
        PrivateKey,
    ) {
        let sk_a = PrivateKey::from_k1_bytes([0x11u8; 32]).unwrap();
        let sk_b = PrivateKey::from_k1_bytes([0x22u8; 32]).unwrap();
        let prod_a: Name = "proda".parse().unwrap();
        let prod_b: Name = "prodb".parse().unwrap();
        let fin_sks: Vec<BlsSecretKey> = (1u8..=3)
            .map(|i| BlsSecretKey::from_seed(&[i.wrapping_mul(23); 32]).unwrap())
            .collect();
        let fin_pol = FinalizerPolicy {
            generation: 1,
            threshold: 2,
            finalizers: fin_sks
                .iter()
                .enumerate()
                .map(|(i, sk)| FinalizerAuthority {
                    description: format!("fin-{i}"),
                    weight: 1,
                    public_key: sk.public_key(),
                })
                .collect(),
        };
        let mk_prod = |name: Name, pk: WirePublicKey| ProducerAuthority {
            producer_name: name,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight { key: pk, weight: 1 }],
            }),
        };
        let schedule = ProducerAuthoritySchedule {
            version: 1,
            producers: vec![
                mk_prod(prod_a, sk_a.public_key()),
                mk_prod(prod_b, sk_b.public_key()),
            ],
        };
        let mut prev_id = [0u8; 32];
        prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
        let gen_fin_ext = FinalityExtension {
            qc_claim: antelope_primitives::QcClaim {
                block_num: 100,
                is_strong_qc: false,
            },
            new_finalizer_policy_diff: Some(
                FinalizerPolicy::default().create_diff(&fin_pol).unwrap(),
            ),
            new_proposer_policy_diff: None,
        };
        let gen_header = BlockHeader {
            timestamp: BlockSlot(100),
            producer: prod_a,
            confirmed: 0,
            previous: Checksum256(prev_id),
            transaction_mroot: Checksum256::ZERO,
            action_mroot: Checksum256::ZERO,
            schedule_version: 1,
            new_producers: None,
            header_extensions: vec![
                HeaderExtension::Finality(gen_fin_ext)
                    .to_extension()
                    .unwrap(),
            ],
        };
        let hs =
            SavannaBlockHeaderState::from_savanna_genesis(gen_header, BTreeSet::new(), schedule)
                .unwrap();
        let leaf = FinalityLeafNode {
            major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: 100,
            timestamp: BlockSlot(100),
            parent_timestamp: BlockSlot(0),
            finality_digest: hs.strong_digest(),
            action_mroot: Checksum256::ZERO,
        };
        let mut tree = IncrementalMerkleTree::default();
        tree.append(leaf.digest().unwrap());
        let valid = SavannaValidState {
            validation_mroots: vec![tree.root()],
            validation_tree: tree,
        };
        (hs, valid, fin_sks, sk_a, sk_b)
    }

    pub(crate) fn sign_empty_child(
        parent: &SavannaBlockHeaderState,
        slot: BlockSlot,
        sk: &PrivateKey,
        qc: Option<Qc>,
        valid: &SavannaValidState,
        timing: &TimingSpec,
    ) -> (SavannaBlockHeaderState, SavannaValidState, Vec<u8>) {
        let producer = parent
            .producer_for_block_at(slot, timing)
            .unwrap()
            .producer_name;
        let qc_claim = qc
            .as_ref()
            .map(|q| QcClaim::from(q.to_qc_claim()))
            .unwrap_or_else(|| parent.latest_qc_claim());
        let f_mroot = parent.finality_mroot_claim_for(valid, qc_claim).unwrap();
        let applied = parent
            .build_next_header_state(
                NextHeaderBuildInput {
                    timestamp: slot,
                    producer,
                    transaction_mroot: Checksum256::ZERO,
                    qc_claim,
                    finality_mroot_claim: f_mroot,
                    new_protocol_feature_activations: Vec::new(),
                    new_proposer_policy: None,
                    new_finalizer_policy: None,
                },
                timing,
            )
            .unwrap();
        let sig = sk.sign_digest(&applied.block_id).unwrap();
        let mut block_extensions = Vec::new();
        if let Some(q) = qc {
            block_extensions.push(
                BlockExtension::QuorumCertificate(Box::new(
                    antelope_primitives::QuorumCertificateExtension { qc: q },
                ))
                .to_extension()
                .unwrap(),
            );
        }
        let sb = SignedBlock {
            signed_header: SignedBlockHeader {
                header: applied.state.header().clone(),
                producer_signature: sig,
            },
            transactions: Vec::new(),
            block_extensions,
        };
        let leaf = FinalityLeafNode {
            major_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MAJOR,
            minor_version: antelope_finality::LIGHT_HEADER_PROTOCOL_VERSION_MINOR,
            block_num: applied.block_num,
            timestamp: slot,
            parent_timestamp: parent.timestamp(),
            finality_digest: applied.strong_digest,
            action_mroot: Checksum256::ZERO,
        };
        let next_valid = valid
            .advance(parent.last_final_block_num(), applied.new_lib, &leaf)
            .unwrap();
        (applied.state, next_valid, sb.to_fc_bytes().unwrap())
    }

    fn strong_qc_on(
        tree: &mut SavannaForkTree,
        hs: &SavannaBlockHeaderState,
        fin_sks: &[BlsSecretKey],
    ) -> Qc {
        for sk in &fin_sks[..2] {
            let vote = FinalityVoteMessage {
                block_id: hs.block_id(),
                strong: true,
                finalizer_key: sk.public_key(),
                sig: bls_sign_vote(sk, &hs.strong_digest(), true).unwrap(),
            };
            tree.ingest_vote(&vote).unwrap();
        }
        tree.get_qc_data(&hs.block_id())
            .unwrap()
            .expect("strong QC formed")
    }

    #[test]
    fn prr043_plan_switch_to_rechecks_fork_choice_against_the_current_head() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, _fin_sks, sk_a, _sk_b) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
        let (hs101a, valid101a, raw101a) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        tree.record_applied_block(hs101a.clone(), valid101a.clone(), raw101a, None)
            .unwrap();
        // 101b (slot 102) beats the head 101a (slot 101): a switch is required.
        let (hs101b, _, raw101b) =
            sign_empty_child(&gen_hs, BlockSlot(102), &sk_a, None, &gen_valid, &timing);
        let (outcome, _) = tree.insert_fork_candidate(raw101b, &timing).unwrap();
        assert!(matches!(
            outcome,
            BranchInsertOutcome::SwitchRequired { pop_count: 1, .. }
        ));
        // Deferred: the head stays 101a, and re-planning still wants 101b.
        let planned = tree.plan_switch_to(&hs101b.block_id()).unwrap();
        assert!(
            matches!(
                planned,
                Some(BranchInsertOutcome::SwitchRequired { pop_count: 1, new_head_id, ref apply_branch, .. })
                    if new_head_id == hs101b.block_id() && apply_branch.len() == 1
            ),
            "{planned:?}"
        );
        // Unknown or canonical targets plan nothing.
        assert_eq!(tree.plan_switch_to(&Checksum256::ZERO).unwrap(), None);
        assert_eq!(tree.plan_switch_to(&hs101a.block_id()).unwrap(), None);
        // Our next block 102a (slot 103) now beats 101b: the deferred switch is dropped.
        let (hs102a, valid102a, raw102a) =
            sign_empty_child(&hs101a, BlockSlot(103), &sk_a, None, &valid101a, &timing);
        tree.record_applied_block(hs102a, valid102a, raw102a, None)
            .unwrap();
        assert_eq!(tree.plan_switch_to(&hs101b.block_id()).unwrap(), None);
    }

    #[test]
    fn prr043_head_descends_from_final_block_of_candidate_branch() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _sk_b) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
        // Branch A: 101a <- 102a (strong QC on 101a) <- 103a (strong QC on 102a) finalizes 101a.
        let (hs101a, valid101a, raw101a) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        tree.record_applied_block(hs101a.clone(), valid101a.clone(), raw101a, None)
            .unwrap();
        let qc101a = strong_qc_on(&mut tree, &hs101a, &fin_sks);
        let (hs102a, valid102a, raw102a) = sign_empty_child(
            &hs101a,
            BlockSlot(103),
            &sk_a,
            Some(qc101a.clone()),
            &valid101a,
            &timing,
        );
        tree.record_applied_block(hs102a.clone(), valid102a.clone(), raw102a, Some(&qc101a))
            .unwrap();
        let qc102a = strong_qc_on(&mut tree, &hs102a, &fin_sks);
        let (hs103a, valid103a, raw103a) = sign_empty_child(
            &hs102a,
            BlockSlot(105),
            &sk_a,
            Some(qc102a.clone()),
            &valid102a,
            &timing,
        );
        assert_eq!(hs103a.last_final_block_num(), 101);
        tree.record_applied_block(hs103a.clone(), valid103a, raw103a, Some(&qc102a))
            .unwrap();
        // Branch B: 101b (slot 102) on genesis, made canonical.
        let (hs101b, _, raw101b) =
            sign_empty_child(&gen_hs, BlockSlot(102), &sk_a, None, &gen_valid, &timing);
        tree.insert_fork_candidate(raw101b, &timing).unwrap();

        // A head on branch A descends from 103a's last final block 101a.
        assert!(tree.head_descends_from_final_block_of(&hs103a.block_id(), &hs103a.block_id()));
        // A candidate whose last final block is the root never forces a switch.
        assert!(tree.head_descends_from_final_block_of(&hs103a.block_id(), &hs101b.block_id()));
        // A head on branch B does not descend from 101a: a switch to 103a cannot be deferred.
        tree.set_canonical_head_id(hs101b.block_id());
        assert!(!tree.head_descends_from_final_block_of(&hs101b.block_id(), &hs103a.block_id()));
        // Unknown candidates never defer either.
        assert!(!tree.head_descends_from_final_block_of(&hs101b.block_id(), &Checksum256::ZERO));
    }

    #[test]
    fn fork_tree_aggregates_early_votes_switches_better_fork_and_enforces_sb05_lockout() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _sk_b) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();

        // Build competing siblings 101a (slot 101) and 101b (slot 102).
        let (hs101a, valid101a, raw101a) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        let (_hs101b, _valid101b, raw101b) =
            sign_empty_child(&gen_hs, BlockSlot(102), &sk_a, None, &gen_valid, &timing);

        // Buffer a valid early vote for 101a BEFORE 101a arrives.
        let early_vote = FinalityVoteMessage {
            block_id: hs101a.block_id(),
            strong: true,
            finalizer_key: fin_sks[0].public_key(),
            sig: bls_sign_vote(&fin_sks[0], &hs101a.strong_digest(), true).unwrap(),
        };
        assert_eq!(
            tree.ingest_vote(&early_vote).unwrap(),
            ForkVoteOutcome::Buffered
        );

        // Apply 101a -> early vote drains & is accepted! Second vote achieves strong QC!
        let drained = tree
            .record_applied_block(hs101a.clone(), valid101a.clone(), raw101a, None)
            .unwrap();
        assert_eq!(drained.len(), 1);
        let vote1 = FinalityVoteMessage {
            block_id: hs101a.block_id(),
            strong: true,
            finalizer_key: fin_sks[1].public_key(),
            sig: bls_sign_vote(&fin_sks[1], &hs101a.strong_digest(), true).unwrap(),
        };
        assert_eq!(
            tree.ingest_vote(&vote1).unwrap(),
            ForkVoteOutcome::Accepted {
                block_num: 101,
                quorum_newly_met: true,
                strong_newly_met: true,
            }
        );

        let qc101a = tree
            .get_qc_data(&hs101a.block_id())
            .unwrap()
            .expect("strong QC on 101a");
        assert!(qc101a.is_strong());

        // Competing sibling 101b (slot 102 > 101, same QC timestamp 100) triggers fork switch
        // BEFORE 102a carries the strong QC on 101a!
        let (outcome, _) = tree.insert_fork_candidate(raw101b, &timing).unwrap();
        assert!(matches!(
            outcome,
            BranchInsertOutcome::SwitchRequired { pop_count: 1, .. }
        ));

        // Now advance canonical head with 102a carrying strong QC on 101a -> 102a locks out 101b!
        let (hs102a, valid102a, raw102a) = sign_empty_child(
            &hs101a,
            BlockSlot(103),
            &sk_a,
            Some(qc101a.clone()),
            &valid101a,
            &timing,
        );
        tree.record_applied_block(hs102a.clone(), valid102a, raw102a, Some(&qc101a))
            .unwrap();

        // A competing 101c at slot 104 (even higher slot!) is strictly locked out by SB-05
        // because canonical head 102a carries strong QC on 101a!
        let (_hs101c, _valid101c, raw101c) =
            sign_empty_child(&gen_hs, BlockSlot(104), &sk_a, None, &gen_valid, &timing);
        let (outcome_c, _) = tree.insert_fork_candidate(raw101c, &timing).unwrap();
        assert!(matches!(
            outcome_c,
            BranchInsertOutcome::AddedNonHead {
                locked_out_by_sb05: true,
                ..
            }
        ));
    }

    #[test]
    fn finalizer_voter_pool_persists_safety_dat_and_prevents_equivocation_across_restart() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _) = build_genesis_state();
        let tmp = TempDir::new().unwrap();
        let safety_path = tmp.path().join("safety.dat");

        let (hs101a, _v101a, _r101a) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        let (hs101b_same_slot, _v101b, _r101b) = {
            // Different block_id at the EXACT SAME slot 101 (equivocation trap!).
            let applied = gen_hs
                .build_next_header_state(
                    NextHeaderBuildInput {
                        timestamp: BlockSlot(101),
                        producer: "proda".parse().unwrap(),
                        transaction_mroot: Checksum256([0x99u8; 32]),
                        qc_claim: gen_hs.latest_qc_claim(),
                        finality_mroot_claim: Checksum256::ZERO,
                        new_protocol_feature_activations: Vec::new(),
                        new_proposer_policy: None,
                        new_finalizer_policy: None,
                    },
                    &timing,
                )
                .unwrap();
            (applied.state, gen_valid.clone(), Vec::<u8>::new())
        };

        // Session 1: 2 local finalizer keys vote strong on 101a -> persisted to safety.dat.
        {
            let mut pool = FinalizerVoterPool::open_file_backed(
                &safety_path,
                true,
                &gen_hs,
                vec![fin_sks[0].clone(), fin_sks[1].clone()],
            )
            .unwrap();
            let votes = pool.on_block_accepted(&hs101a, None, None).votes;
            assert_eq!(votes.len(), 2);
            assert!(votes.iter().all(|v| v.strong));
        }

        // Session 2 (restart): reopen safety.dat -> competing block at SAME slot 101 MUST produce
        // ZERO votes (SB-04 monotonicity)!
        {
            let mut pool = FinalizerVoterPool::open_file_backed(
                &safety_path,
                true,
                &gen_hs,
                vec![fin_sks[0].clone(), fin_sks[1].clone()],
            )
            .unwrap();
            let votes = pool.on_block_accepted(&hs101b_same_slot, None, None).votes;
            assert!(
                votes.is_empty(),
                "restarted finalizer must NEVER equivocate at the same slot"
            );
        }
    }

    /// Safety store that refuses to persist one key's record (a failing disk, gate or quorum).
    struct RefuseOneKeyStore {
        inner: antelope_finality::InMemorySafetyStore,
        refused: BlsPublicKey,
    }

    impl SafetyStore for RefuseOneKeyStore {
        fn load(
            &self,
            public_key: &BlsPublicKey,
        ) -> Result<Option<antelope_finality::FinalizerSafetyInfo>, SafetyStoreError> {
            self.inner.load(public_key)
        }

        fn persist_before_vote(
            &mut self,
            public_key: &BlsPublicKey,
            info: &antelope_finality::FinalizerSafetyInfo,
        ) -> Result<(), SafetyStoreError> {
            if *public_key == self.refused {
                return Err(SafetyStoreError::Io("refused for test".to_owned()));
            }
            self.inner.persist_before_vote(public_key, info)
        }
    }

    #[test]
    fn prr069_one_engine_failure_does_not_suppress_other_keys_votes() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _) = build_genesis_state();
        let (hs101, _v101, _r101) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        let store = RefuseOneKeyStore {
            inner: antelope_finality::InMemorySafetyStore::default(),
            refused: fin_sks[0].public_key(),
        };
        let mut pool = FinalizerVoterPool::new_with_store(
            store,
            &gen_hs,
            vec![fin_sks[0].clone(), fin_sks[1].clone()],
        )
        .unwrap();

        // Before PRR-069 the first key's persist failure aborted the round for every key.
        let round = pool.on_block_accepted(&hs101, None, None);
        assert_eq!(round.votes.len(), 1, "the healthy key must still vote");
        assert_eq!(round.votes[0].finalizer_key, fin_sks[1].public_key());
        assert_eq!(round.failures.len(), 1);
        assert_eq!(round.failures[0].0, Some(fin_sks[0].public_key()));
        // SB-04: the refused key's record was never persisted, so it never voted.
        assert!(
            pool.shared_store()
                .with_store(|s| s.load(&fin_sks[0].public_key()).unwrap())
                .is_none()
        );
    }

    #[test]
    fn prr069_standby_pool_fast_forwards_only_inside_the_ungated_scope() {
        use crate::ha_mesh::{FsiReplicationDispatcher, FsiSyncMode, HaSafetyStore, HaSigningGate};

        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
        let strong_qc_on = |tree: &mut SavannaForkTree, hs: &SavannaBlockHeaderState| {
            for sk in &fin_sks[..2] {
                tree.ingest_vote(&FinalityVoteMessage {
                    block_id: hs.block_id(),
                    strong: true,
                    finalizer_key: sk.public_key(),
                    sig: bls_sign_vote(sk, &hs.strong_digest(), true).unwrap(),
                })
                .unwrap();
            }
            let qc = tree
                .get_qc_data(&hs.block_id())
                .unwrap()
                .expect("strong QC");
            assert!(qc.is_strong());
            qc
        };
        let (hs101, v101, r101) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        tree.record_applied_block(hs101.clone(), v101.clone(), r101, None)
            .unwrap();
        let qc101 = strong_qc_on(&mut tree, &hs101);
        let (hs102, v102, r102) = sign_empty_child(
            &hs101,
            BlockSlot(102),
            &sk_a,
            Some(qc101.clone()),
            &v101,
            &timing,
        );
        tree.record_applied_block(hs102.clone(), v102, r102, Some(&qc101))
            .unwrap();
        // A strong QC on #102 that contains our key: the standby lags it (PRR-069 trigger).
        let qc102 = strong_qc_on(&mut tree, &hs102);

        let tmp = TempDir::new().unwrap();
        let file =
            FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
        let clock = crate::ha_mesh::ManualClock::new(1_000_000);
        let gate = HaSigningGate::new_managed_standby_with_clock(Arc::new(clock));
        let (tx, mut rx) = tokio::sync::mpsc::unbounded_channel();
        let disp = FsiReplicationDispatcher::new(
            tx,
            FsiSyncMode::Quorum,
            std::time::Duration::from_millis(20),
        );
        let ha_store = HaSafetyStore::managed(file, gate, disp);
        let mut pool =
            FinalizerVoterPool::new_with_store(ha_store.clone(), &gen_hs, vec![fin_sks[0].clone()])
                .unwrap();

        // Gated (the old writer path): the closed gate refuses the persist.
        let round = pool.maybe_update_fsi_from_block_qc(&qc102, &hs102);
        assert!(!round.fast_forwarded);
        assert_eq!(round.failures.len(), 1);

        // Inside the scope the record advances on disk, nothing is replicated or signed.
        let round = {
            let _scope = ha_store.fast_forward_scope();
            pool.maybe_update_fsi_from_block_qc(&qc102, &hs102)
        };
        assert!(round.failures.is_empty(), "{:?}", round.failures);
        assert!(round.fast_forwarded);
        assert!(round.votes.is_empty());
        let persisted = ha_store
            .load(&fin_sks[0].public_key())
            .unwrap()
            .expect("fast-forwarded record on disk");
        assert_eq!(persisted.last_vote.unwrap().block_id, hs102.block_id());
        assert_eq!(persisted.lock.unwrap().block_id, hs101.block_id());
        assert!(rx.try_recv().is_err(), "fast-forward must never replicate");
        assert_eq!(ha_store.ungated_fast_forward_merges(), 1);
    }

    #[test]
    fn fork_cache_rejects_poisoned_body_and_config_redacts_secrets() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, _fin_sks, sk_a, _) = build_genesis_state();

        // 1. ProducerNodeConfig::Debug MUST redact raw signature_providers secrets.
        let pvt = sk_a.to_pvt_string();
        let pub_str = antelope_crypto::format_ecdsa_public_key(&sk_a.public_key()).unwrap();
        let cfg = ProducerNodeConfig {
            signature_providers: vec![format!("{pub_str}=KEY:{pvt}")],
            ..ProducerNodeConfig::default()
        };
        let dbg = format!("{cfg:?}");
        assert!(
            !dbg.contains(&pvt),
            "ProducerNodeConfig Debug output leaked raw private key!"
        );
        assert!(dbg.contains("[REDACTED; 1 entries]"));

        // 2. Submitting an off-head block with valid header/producer sig but tampered transactions
        //    (`transaction_mroot` mismatch) MUST fail BEFORE caching, allowing the honest block!
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
        let (hs101a, v101a, raw101a) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        tree.record_applied_block(hs101a, v101a, raw101a, None)
            .unwrap();

        let (hs101b, _v101b, raw101b_legit) =
            sign_empty_child(&gen_hs, BlockSlot(102), &sk_a, None, &gen_valid, &timing);
        let mut poisoned = SignedBlock::from_fc_bytes(&raw101b_legit).unwrap();
        poisoned
            .transactions
            .push(antelope_primitives::TransactionReceipt {
                header: antelope_primitives::TransactionReceiptHeader {
                    status: antelope_primitives::TransactionStatus::Executed,
                    cpu_usage_us: 100,
                    net_usage_words: antelope_primitives::VarUint32(1),
                },
                trx: antelope_primitives::TransactionReceiptTrx::Id(Checksum256([0xEEu8; 32])),
            });
        let raw_poisoned = poisoned.to_fc_bytes().unwrap();

        assert!(
            tree.insert_fork_candidate(raw_poisoned, &timing).is_err(),
            "poisoned block body with mismatched transaction_mroot MUST be rejected"
        );
        assert!(
            !tree.contains(&hs101b.block_id()),
            "rejected poisoned block MUST NOT occupy nodes[block_id]"
        );

        let (outcome, _) = tree
            .insert_fork_candidate(raw101b_legit, &timing)
            .expect("legitimate block with same block_id MUST succeed after poisoned attempt");
        assert!(matches!(
            outcome,
            BranchInsertOutcome::SwitchRequired { .. }
        ));
        assert!(tree.contains(&hs101b.block_id()));
    }

    /// PRR-047: a side-branch block that nobody signed is rejected on its signature, before
    /// its body is hashed. The block here fails both checks, so the error names the one that
    /// ran first.
    #[test]
    fn an_unsigned_side_branch_block_is_rejected_before_its_body_is_hashed() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, _fin_sks, sk_a, _) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
        let (hs101a, v101a, raw101a) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        tree.record_applied_block(hs101a.clone(), v101a.clone(), raw101a, None)
            .unwrap();
        let (hs102a, v102a, raw102a) =
            sign_empty_child(&hs101a, BlockSlot(102), &sk_a, None, &v101a, &timing);
        tree.record_applied_block(hs102a, v102a, raw102a, None)
            .unwrap();

        // A competing child of the head's parent, whose id every peer knows: the right
        // producer for its slot, a signature from a key outside its authority, and a body
        // that does not hash to `transaction_mroot`.
        let (_, _, raw_legit) =
            sign_empty_child(&hs101a, BlockSlot(103), &sk_a, None, &v101a, &timing);
        let mut forged = SignedBlock::from_fc_bytes(&raw_legit).unwrap();
        forged
            .transactions
            .push(antelope_primitives::TransactionReceipt {
                header: antelope_primitives::TransactionReceiptHeader {
                    status: antelope_primitives::TransactionStatus::Executed,
                    cpu_usage_us: 100,
                    net_usage_words: antelope_primitives::VarUint32(1),
                },
                trx: antelope_primitives::TransactionReceiptTrx::Id(Checksum256([0xEEu8; 32])),
            });
        let forged_id = forged.signed_header.header.block_id().unwrap();
        let outsider = PrivateKey::from_k1_bytes([0x77u8; 32]).unwrap();
        assert_ne!(outsider.public_key(), sk_a.public_key());
        forged.signed_header.producer_signature = outsider.sign_digest(&forged_id).unwrap();
        let raw_forged = forged.to_fc_bytes().unwrap();

        let err = tree
            .insert_fork_candidate(raw_forged, &timing)
            .unwrap_err()
            .to_string();
        assert!(
            err.contains("producer_signature is not from a key of"),
            "the signature must be what rejects it: {err}"
        );
        assert!(!err.contains("body integrity"), "{err}");
        assert!(!tree.contains(&forged_id));

        // The signed block with the same parent is still accepted afterwards.
        tree.insert_fork_candidate(raw_legit, &timing).unwrap();
    }

    #[test]
    fn prr043_spring_block_deadline_parity_table() {
        // Mainnet shape: 500 ms / 12, produce-block-offset-ms = 450.
        let main = TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        };
        let effort = produce_block_cpu_effort_us(&main, DEFAULT_PRODUCE_BLOCK_OFFSET_MS).unwrap();
        assert_eq!(effort, 462_500);
        assert_eq!(default_produce_block_cpu_effort_us(&main), 462_500);
        let r = BlockSlot::new(1_200_000_000); // round start (multiple of 12)
        let ts = |slot: u32| main.slot_to_timestamp_us(BlockSlot::new(slot)).unwrap();
        let start = |slot: u32| {
            production_round_block_start_time_us(&main, effort, BlockSlot::new(slot)).unwrap()
        };
        let deadline = |slot: u32| {
            calculate_producing_block_deadline_us(&main, effort, BlockSlot::new(slot)).unwrap()
        };
        let r0 = r.as_u32();
        assert_eq!(start(r0), ts(r0) - 500_000);
        assert_eq!(deadline(r0), ts(r0) - 37_500);
        assert_eq!(deadline(r0 + 11), ts(r0 + 11) - 450_000);
        for i in 0..11 {
            assert_eq!(
                start(r0 + i + 1),
                deadline(r0 + i),
                "no gap between blocks {i}"
            );
        }

        // Alcor shape: 200 ms / 30.
        let alcor = TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 30,
        };
        let alcor_effort =
            produce_block_cpu_effort_us(&alcor, DEFAULT_PRODUCE_BLOCK_OFFSET_MS).unwrap();
        assert_eq!(alcor_effort, 185_000);
        let a_last = BlockSlot::new(300_000_029);
        assert_eq!(
            calculate_producing_block_deadline_us(&alcor, alcor_effort, a_last).unwrap(),
            alcor.slot_to_timestamp_us(a_last).unwrap() - 450_000
        );

        // Spring rejects offsets outside [0, reps * interval).
        assert!(produce_block_cpu_effort_us(&main, 6_000).is_err());
        assert_eq!(
            produce_block_cpu_effort_us(&main, 5_999).unwrap(),
            500_000 - 499_916
        );
        // A round too short for the default offset falls back to the full interval.
        let tiny = TimingSpec {
            block_interval_ms: 400,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 1,
        };
        assert!(produce_block_cpu_effort_us(&tiny, DEFAULT_PRODUCE_BLOCK_OFFSET_MS).is_err());
        assert_eq!(default_produce_block_cpu_effort_us(&tiny), 400_000);
    }

    fn mainnet_timing() -> TimingSpec {
        TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        }
    }

    fn alcor_timing() -> TimingSpec {
        TimingSpec {
            block_interval_ms: 200,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 30,
        }
    }

    #[test]
    fn prr043_pending_block_slot_is_spring_floor_plus_one() {
        let t = mainnet_timing();
        let w = BlockSlot::new(1_200_000_005);
        let ts_w = t.slot_to_timestamp_us(w).unwrap();
        let older = BlockSlot::new(w.as_u32() - 7);
        // now in [ts(W), ts(W+1)) with an older head: W + 1.
        for now in [ts_w, ts_w + 1, ts_w + 499_999] {
            assert_eq!(
                calculate_pending_block_slot(now, older, &t),
                BlockSlot::new(w.as_u32() + 1)
            );
        }
        // head == W + 1 (own block released early): W + 2.
        assert_eq!(
            calculate_pending_block_slot(ts_w + 10, BlockSlot::new(w.as_u32() + 1), &t),
            BlockSlot::new(w.as_u32() + 2)
        );
        // A head further in the future is respected.
        assert_eq!(
            calculate_pending_block_slot(ts_w, BlockSlot::new(w.as_u32() + 40), &t),
            BlockSlot::new(w.as_u32() + 41)
        );
    }

    #[test]
    fn prr043_planner_starts_a_round_one_interval_before_its_first_timestamp() {
        let t = mainnet_timing();
        let effort = default_produce_block_cpu_effort_us(&t);
        let r = 1_200_000_000u32; // round start
        let ts = |slot: u32| t.slot_to_timestamp_us(BlockSlot::new(slot)).unwrap();

        // now = ts(R) - 499 ms, head at R - 1: produce R now, deadline ts(R) - 37.5 ms. The old
        // planner waited until ts(R).
        assert_eq!(
            plan_wall_clock_production(ts(r) - 499_000, BlockSlot::new(r - 1), &t, effort).unwrap(),
            ProductionPlan::Produce {
                slot: BlockSlot::new(r),
                deadline_unix_us: ts(r) - 37_500,
            }
        );
        // The predecessor's last block R - 1 arrived early: before ts(R - 1) the first block of
        // our round waits for its start.
        assert_eq!(
            plan_wall_clock_production(ts(r - 1) - 1, BlockSlot::new(r - 1), &t, effort).unwrap(),
            ProductionPlan::WaitUntil {
                slot: BlockSlot::new(r),
                unix_us: ts(r - 1),
            }
        );
        // R produced early: the next block waits for start(R + 1) = deadline(R).
        let plan =
            plan_wall_clock_production(ts(r) - 100_000, BlockSlot::new(r), &t, effort).unwrap();
        assert_eq!(
            plan,
            ProductionPlan::WaitUntil {
                slot: BlockSlot::new(r + 1),
                unix_us: ts(r) - 37_500,
            }
        );
        assert_eq!(plan.slot(), BlockSlot::new(r + 1));
        // At start(R + 1) it is produced with deadline(R + 1).
        assert_eq!(
            plan_wall_clock_production(ts(r) - 37_500, BlockSlot::new(r), &t, effort).unwrap(),
            ProductionPlan::Produce {
                slot: BlockSlot::new(r + 1),
                deadline_unix_us: calculate_producing_block_deadline_us(
                    &t,
                    effort,
                    BlockSlot::new(r + 1)
                )
                .unwrap(),
            }
        );
        // A block that starts after its deadline is still produced (Spring), with that deadline.
        let late =
            plan_wall_clock_production(ts(r + 3), BlockSlot::new(r + 2), &t, effort).unwrap();
        assert_eq!(late.slot(), BlockSlot::new(r + 4));
        assert!(
            matches!(late, ProductionPlan::Produce { deadline_unix_us, .. }
            if deadline_unix_us == calculate_producing_block_deadline_us(&t, effort, BlockSlot::new(r + 4)).unwrap())
        );
    }

    /// Multi-round simulation of the wall-clock loop: every block starts when the planner allows
    /// it and the writer is free, stops taking candidates at its deadline, then spends a fixed
    /// post-deadline overhead `f` (finalize, sign, commit). No own slot is skipped, lateness stays
    /// bounded by `f`, every signed slot stays within the PRR-041 signing ceiling, and the last
    /// block of the round plus a 300 ms propagation allowance reaches the successor before its
    /// first block starts (`ts(last)`).
    #[test]
    fn prr043_round_simulation_hands_off_in_time_and_skips_no_slot() {
        for timing in [mainnet_timing(), alcor_timing()] {
            let reps = timing.blocks_per_round;
            let effort = default_produce_block_cpu_effort_us(&timing);
            for overhead_us in [0i64, 5_000, 20_000] {
                let round_start = 1_200_000_000u32 - 1_200_000_000 % reps;
                let mut head = BlockSlot::new(round_start - 1);
                let mut now = timing
                    .slot_to_timestamp_us(BlockSlot::new(round_start - 2))
                    .unwrap();
                let mut produced = 0u32;
                while produced < reps {
                    match plan_wall_clock_production(now, head, &timing, effort).unwrap() {
                        ProductionPlan::WaitUntil { unix_us, .. } => {
                            assert!(unix_us > now);
                            now = unix_us;
                        }
                        ProductionPlan::Produce {
                            slot,
                            deadline_unix_us,
                        } => {
                            assert_eq!(
                                slot,
                                BlockSlot::new(head.as_u32() + 1),
                                "{timing:?} f={overhead_us}: slot skipped"
                            );
                            let start = production_round_block_start_time_us(&timing, effort, slot)
                                .unwrap();
                            assert!(now - start <= overhead_us, "lateness grew past f");
                            let released = deadline_unix_us.max(now) + overhead_us;
                            assert!(
                                slot <= signed_slot_ceiling(
                                    released,
                                    &timing,
                                    default_produce_block_offset_us()
                                ),
                                "signed slot beyond the PRR-041 ceiling"
                            );
                            let ts_slot = timing.slot_to_timestamp_us(slot).unwrap();
                            if is_last_block_of_round(slot, &timing) {
                                assert!(
                                    released + 300_000 <= ts_slot,
                                    "{timing:?} f={overhead_us}: last block reaches the successor late"
                                );
                            }
                            head = slot;
                            now = released;
                            produced += 1;
                        }
                    }
                }
                assert_eq!(head.as_u32(), round_start + reps - 1);
            }
        }
    }

    #[test]
    fn fork_tree_verified_qc_proof_helpers_match_honest_qc_and_reject_tampered_qc() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();

        let (hs101, valid101, raw101) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        tree.record_applied_block(hs101.clone(), valid101.clone(), raw101, None)
            .unwrap();

        // Before quorum is met, no QC/proof is available.
        assert!(
            tree.best_qc_for_parent_with_proof(&hs101.block_id())
                .is_none()
        );

        // Ingest 2 of 3 strong finalizer votes on #101 -> local Strong QC + VerifiedQcProof ready!
        for sk in &fin_sks[0..2] {
            let vote = FinalityVoteMessage {
                block_id: hs101.block_id(),
                strong: true,
                finalizer_key: sk.public_key(),
                sig: bls_sign_vote(sk, &hs101.strong_digest(), true).unwrap(),
            };
            let outcome = tree.ingest_vote(&vote).unwrap();
            assert!(matches!(outcome, ForkVoteOutcome::Accepted { .. }));
        }

        let (qc101, maybe_proof) = tree
            .best_qc_for_parent_with_proof(&hs101.block_id())
            .expect("best QC with proof for #101");
        let proof101 = maybe_proof.expect("locally aggregated votes must yield VerifiedQcProof");
        assert!(qc101.is_strong());
        assert_eq!(qc101.block_num, 101);

        // Exact match returns Some(proof).
        let matched = tree
            .matching_verified_qc_proof(&hs101.block_id(), &qc101)
            .expect("identical incoming QC must hit VerifiedQcProof fast-path");
        assert_eq!(matched, proof101);

        // Tampered BLS signature bytes MUST return None (fail-closed!).
        let mut tampered_sig_qc = qc101.clone();
        tampered_sig_qc.active_policy_sig.sig.0[0] ^= 0x01;
        assert!(
            tree.matching_verified_qc_proof(&hs101.block_id(), &tampered_sig_qc)
                .is_none(),
            "tampered QC signature must never match local VerifiedQcProof"
        );

        // Tampered voter bitset MUST return None (fail-closed!).
        let mut tampered_bits_qc = qc101.clone();
        let bits = tampered_bits_qc
            .active_policy_sig
            .strong_votes
            .as_mut()
            .expect("strong_votes");
        bits.set(1, false);
        bits.set(2, true);
        assert!(
            tree.matching_verified_qc_proof(&hs101.block_id(), &tampered_bits_qc)
                .is_none(),
            "tampered QC voter bitset must never match local VerifiedQcProof"
        );

        // Recording block #102 with verified proof preserves proof on ancestor #101.
        let (hs102, valid102, raw102) = sign_empty_child(
            &hs101,
            BlockSlot(102),
            &sk_a,
            Some(qc101.clone()),
            &valid101,
            &timing,
        );
        tree.record_applied_block_with_qc_proof(
            hs102.clone(),
            valid102,
            raw102,
            Some(&qc101),
            Some(&proof101),
        )
        .unwrap();

        // QC #101 is already claimed in #102, so best_qc_for_parent_with_proof(&hs102) returns None,
        // while matching_verified_qc_proof still matches #101 on #102's ancestry and rejects tamper.
        assert!(
            tree.best_qc_for_parent_with_proof(&hs102.block_id())
                .is_none()
        );
        assert_eq!(
            tree.matching_verified_qc_proof(&hs102.block_id(), &qc101),
            Some(proof101)
        );
        assert!(
            tree.matching_verified_qc_proof(&hs102.block_id(), &tampered_sig_qc)
                .is_none()
        );
    }

    /// Signs an empty child of `parent` at `slot` with whichever test producer owns that slot.
    fn scheduled_child(
        parent: &SavannaBlockHeaderState,
        parent_valid: &SavannaValidState,
        slot: u32,
        sk_a: &PrivateKey,
        sk_b: &PrivateKey,
        timing: &TimingSpec,
    ) -> (SavannaBlockHeaderState, SavannaValidState, Vec<u8>) {
        let slot = BlockSlot(slot);
        let producer = parent
            .producer_for_block_at(slot, timing)
            .unwrap()
            .producer_name;
        let sk = if producer == "proda".parse::<Name>().unwrap() {
            sk_a
        } else {
            sk_b
        };
        sign_empty_child(parent, slot, sk, None, parent_valid, timing)
    }

    #[test]
    fn prr053_canonical_chain_longer_than_both_caps_keeps_accepting_fork_candidates() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, _fin, sk_a, sk_b) = build_genesis_state();
        let (_, _, probe) = scheduled_child(&gen_hs, &gen_valid, 101, &sk_a, &sk_b, &timing);
        let limits = ForkTreeLimits {
            max_noncanonical_nodes: 4,
            max_noncanonical_raw_bytes: 4 * probe.len(),
        };
        let mut tree =
            SavannaForkTree::new_from_root_with_limits(gen_hs.clone(), gen_valid.clone(), limits)
                .unwrap();

        // Finality stall: a canonical chain 5x longer than both caps (no LIB advance, no prune).
        let mut chain = vec![(gen_hs.clone(), gen_valid.clone())];
        let mut canonical_bytes = 0usize;
        for slot in 101..=120u32 {
            let (p_hs, p_valid) = chain.last().unwrap().clone();
            let (hs, valid, raw) = scheduled_child(&p_hs, &p_valid, slot, &sk_a, &sk_b, &timing);
            canonical_bytes += raw.len();
            tree.record_applied_block(hs.clone(), valid.clone(), raw, None)
                .unwrap();
            chain.push((hs, valid));
        }
        assert!(tree.node_count() > limits.max_noncanonical_nodes);
        assert!(canonical_bytes > limits.max_noncanonical_raw_bytes);
        let usage = tree.usage();
        assert_eq!(usage.canonical_nodes, 21);
        assert_eq!(usage.noncanonical_nodes, 0);
        assert_eq!(usage.noncanonical_raw_bytes, 0);

        // A microfork off block #115 (slot 115) still links and wins on timestamp.
        let (base_hs, base_valid) = chain[15].clone();
        assert_eq!(base_hs.timestamp(), BlockSlot(115));
        let (win_hs, win_valid, win_raw) =
            scheduled_child(&base_hs, &base_valid, 121, &sk_a, &sk_b, &timing);
        let (outcome, _) = tree
            .insert_fork_candidate(win_raw.clone(), &timing)
            .unwrap();
        assert!(matches!(
            outcome,
            BranchInsertOutcome::SwitchRequired { pop_count: 5, .. }
        ));
        assert_eq!(tree.usage().noncanonical_nodes, 1);

        // Switch: the winner becomes canonical, the abandoned #116..#120 become non-canonical.
        tree.record_applied_block(win_hs.clone(), win_valid, win_raw, None)
            .unwrap();
        assert_eq!(tree.canonical_head_id(), win_hs.block_id());
        let usage = tree.usage();
        assert_eq!(usage.canonical_nodes, 17);
        assert_eq!(usage.noncanonical_nodes, 5);

        // The next microfork evicts the oldest abandoned blocks instead of wedging the node.
        let (_, _, next_raw) = scheduled_child(&base_hs, &base_valid, 122, &sk_a, &sk_b, &timing);
        let (outcome, _) = tree.insert_fork_candidate(next_raw, &timing).unwrap();
        assert!(matches!(
            outcome,
            BranchInsertOutcome::SwitchRequired { pop_count: 1, .. }
        ));
        let usage = tree.usage();
        assert_eq!(usage.noncanonical_nodes, 4);
        assert_eq!(usage.evicted_total, 2);
        assert_eq!(usage.rejected_total, 0);
        assert_eq!(usage.canonical_nodes, 17);
    }

    #[test]
    fn prr053_noncanonical_branch_flood_stays_bounded() {
        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, _fin, sk_a, sk_b) = build_genesis_state();
        let limits = ForkTreeLimits {
            max_noncanonical_nodes: 3,
            max_noncanonical_raw_bytes: usize::MAX,
        };
        let mut tree =
            SavannaForkTree::new_from_root_with_limits(gen_hs.clone(), gen_valid.clone(), limits)
                .unwrap();
        let (hs101, valid101, raw101) =
            scheduled_child(&gen_hs, &gen_valid, 101, &sk_a, &sk_b, &timing);
        tree.record_applied_block(hs101.clone(), valid101.clone(), raw101, None)
            .unwrap();
        let (hs102, valid102, raw102) =
            scheduled_child(&hs101, &valid101, 102, &sk_a, &sk_b, &timing);
        tree.record_applied_block(hs102, valid102, raw102, None)
            .unwrap();

        // Flood of competing siblings of #102: never more than the non-canonical budget.
        for slot in 110..140u32 {
            let (_, _, raw) = scheduled_child(&hs101, &valid101, slot, &sk_a, &sk_b, &timing);
            tree.insert_fork_candidate(raw, &timing).unwrap();
            let usage = tree.usage();
            assert!(usage.noncanonical_nodes <= limits.max_noncanonical_nodes);
            assert_eq!(usage.canonical_nodes, 3);
            assert_eq!(tree.node_count(), 3 + usage.noncanonical_nodes);
        }
        assert_eq!(tree.usage().noncanonical_nodes, 3);

        // A candidate older than every retained branch cannot displace them: rejected.
        let (_, _, stale_raw) = scheduled_child(&hs101, &valid101, 105, &sk_a, &sk_b, &timing);
        let err = tree.insert_fork_candidate(stale_raw, &timing).unwrap_err();
        assert!(
            err.to_string().contains("non-canonical fork tree budget"),
            "unexpected error: {err:#}"
        );
        let usage = tree.usage();
        assert_eq!(usage.noncanonical_nodes, 3);
        assert_eq!(usage.rejected_total, 1);
        assert_eq!(usage.evicted_total, 27);

        // The byte budget is enforced on the non-canonical part as well.
        let (_, _, probe) = scheduled_child(&hs101, &valid101, 150, &sk_a, &sk_b, &timing);
        let byte_limits = ForkTreeLimits {
            max_noncanonical_nodes: usize::MAX,
            max_noncanonical_raw_bytes: 2 * probe.len() + probe.len() / 2,
        };
        let mut tree = SavannaForkTree::new_from_root_with_limits(
            gen_hs.clone(),
            gen_valid.clone(),
            byte_limits,
        )
        .unwrap();
        for slot in [101u32, 102, 103] {
            let (_, _, raw) = scheduled_child(&gen_hs, &gen_valid, slot, &sk_a, &sk_b, &timing);
            tree.insert_fork_candidate(raw, &timing).unwrap();
        }
        let usage = tree.usage();
        assert_eq!(usage.noncanonical_nodes, 2);
        assert!(usage.noncanonical_raw_bytes <= byte_limits.max_noncanonical_raw_bytes);
        assert_eq!(usage.evicted_total, 1);
    }

    #[test]
    fn producer_drain_window_and_safety_threshold_math() {
        let timing = TimingSpec {
            block_interval_ms: 200,
            blocks_per_round: 30,
            epoch_ms: 946_684_800_000,
        };
        let (root_hs, _root_valid, _fin_sks, _sk_a, _sk_b) = build_genesis_state();
        // `build_genesis_state()` starts at slot 100 and schedules 2 producers (`proda` at even rounds, `prodb` at odd rounds).
        let local: HashSet<Name> = [Name::from_str("proda").unwrap()].into_iter().collect();

        // At `now_slot == head.timestamp` (100), `eval_slot` advances to 101 (`prodb`'s round 90..=119 -> 19 slots to 120).
        let w_at_head = compute_producer_window(&root_hs, &local, BlockSlot(100), &timing);
        assert!(!w_at_head.in_own_round);
        assert_eq!(w_at_head.slots_until_own_round, Some(19));

        // Slot 120..=149 is `proda`'s active round (120 / 30 % 2 == 0).
        let w_start = compute_producer_window(&root_hs, &local, BlockSlot(120), &timing);
        assert!(w_start.in_own_round);
        assert_eq!(w_start.remaining_round_slots, 30);
        assert_eq!(w_start.slots_until_own_round, Some(0));
        assert!(!is_safe_to_drain_now(false, &w_start, 10, &timing));
        // Paused producer is always safe to drain immediately.
        assert!(is_safe_to_drain_now(true, &w_start, 10, &timing));

        // Final slot of `proda`'s round (149): 1 slot remaining.
        let w_last = compute_producer_window(&root_hs, &local, BlockSlot(149), &timing);
        assert!(w_last.in_own_round);
        assert_eq!(w_last.remaining_round_slots, 1);
        assert!(!is_safe_to_drain_now(false, &w_last, 10, &timing));

        // Slot 150 starts `prodb`'s round: 30 slots (6.0s) until `proda`'s next round at slot 180.
        let w_quiet = compute_producer_window(&root_hs, &local, BlockSlot(150), &timing);
        assert!(!w_quiet.in_own_round);
        assert_eq!(w_quiet.remaining_round_slots, 0);
        assert_eq!(w_quiet.slots_until_own_round, Some(30));
        assert_eq!(w_quiet.seconds_until_own_round, Some(6.0));
        assert!(is_safe_to_drain_now(false, &w_quiet, 5, &timing));
        assert!(!is_safe_to_drain_now(false, &w_quiet, 10, &timing));

        // Non-scheduled producer (or empty local set) is always safe immediately.
        let empty: HashSet<Name> = HashSet::new();
        let w_none = compute_producer_window(&root_hs, &empty, BlockSlot(60), &timing);
        assert!(!w_none.in_own_round);
        assert_eq!(w_none.slots_until_own_round, None);
        assert!(is_safe_to_drain_now(false, &w_none, 10, &timing));
    }

    /// PRR-046: votes verified off the chain writer by the vote pool still form a strong QC in
    /// the fork tree, an early vote waits for its block, a forged vote never reaches the tree,
    /// and a vote the tree already aggregated is a free duplicate for the pool.
    #[test]
    fn prr046_off_writer_verified_votes_form_a_qc_in_the_fork_tree() {
        use crate::p2p_server::{InboundPeerControl, PeerRegistry};
        use crate::vote_processor::{
            VoteEvent, VotePeer, VoteProcessor, VoteProcessorConfig, VoteSubmit,
        };
        use std::time::{Duration, Instant};

        let timing = TimingSpec::ANTELOPE_500MS;
        let (gen_hs, gen_valid, fin_sks, sk_a, _) = build_genesis_state();
        let mut tree = SavannaForkTree::new_from_root(gen_hs.clone(), gen_valid.clone()).unwrap();
        let registry = Arc::new(VoteTargetRegistry::default());
        tree.attach_vote_targets(Arc::clone(&registry));
        assert!(registry.get(&gen_hs.block_id()).is_some(), "root published");
        let stats = Arc::new(PeerRegistry::new());
        let (vp, mut rx, _workers) = VoteProcessor::start(
            VoteProcessorConfig::default(),
            Arc::clone(&registry),
            Arc::new(|| (100, 101)),
            Arc::clone(&stats),
            Arc::new(|_: &WireVoteMessage, _: &VotePeer| {}),
        );
        let (hs101, valid101, raw101) =
            sign_empty_child(&gen_hs, BlockSlot(101), &sk_a, None, &gen_valid, &timing);
        let id = hs101.block_id();
        let wire_vote = |signer: usize| -> Box<WireVoteMessage> {
            Box::new(finality_vote_to_wire(&FinalityVoteMessage {
                block_id: id,
                strong: true,
                finalizer_key: fin_sks[signer].public_key(),
                sig: bls_sign_vote(&fin_sks[signer], &hs101.strong_digest(), true).unwrap(),
            }))
        };
        let peer = |port: u16| {
            let (control, close_rx) = InboundPeerControl::with_close_receiver();
            (
                VotePeer::inbound(std::net::SocketAddr::from(([127, 0, 0, 1], port)), control),
                close_rx,
            )
        };
        let wait = |what: &str, cond: &dyn Fn() -> bool| {
            let deadline = Instant::now() + Duration::from_secs(10);
            while !cond() {
                assert!(Instant::now() < deadline, "timed out waiting for {what}");
                std::thread::sleep(Duration::from_millis(5));
            }
        };
        let (a, a_close) = peer(9101);
        let (b, b_close) = peer(9102);
        let (c, c_close) = peer(9103);

        // Early vote: block 101 is not known yet.
        assert_eq!(vp.submit(&a, wire_vote(0), None), VoteSubmit::Queued);
        wait("early vote buffered", &|| vp.buffered() == 1);
        // A forged copy of finalizer 2's vote (finalizer 1's signature).
        let mut forged = wire_vote(1);
        forged.finalizer_key = WireBlsPublicKey::from(fin_sks[2].public_key());

        tree.record_applied_block(hs101.clone(), valid101, raw101, None)
            .unwrap();
        assert_eq!(vp.submit(&b, wire_vote(1), None), VoteSubmit::Queued);
        assert_eq!(vp.submit(&c, forged, None), VoteSubmit::Queued);

        let mut verified = Vec::new();
        let mut rejected = 0;
        let deadline = Instant::now() + Duration::from_secs(10);
        while verified.len() < 2 || rejected < 1 {
            assert!(Instant::now() < deadline, "votes not processed");
            match rx.try_recv() {
                Ok(VoteEvent::Verified(v)) => verified.push(v),
                Ok(VoteEvent::Rejected) => rejected += 1,
                Err(_) => std::thread::sleep(Duration::from_millis(5)),
            }
        }
        assert!(c_close.borrow().is_some(), "forged vote closes its sender");
        assert!(a_close.borrow().is_none() && b_close.borrow().is_none());

        let mut quorum = false;
        for v in verified {
            match tree.ingest_vote(&wire_vote_to_finality(v.vote())).unwrap() {
                ForkVoteOutcome::Accepted {
                    block_num: 101,
                    quorum_newly_met,
                    strong_newly_met,
                } => quorum |= quorum_newly_met && strong_newly_met,
                other => panic!("verified vote not aggregated: {other:?}"),
            }
            // Aggregated: the pool's "already verified" mark stands.
            v.commit();
        }
        assert!(quorum, "two of three strong votes form the QC");
        let qc = tree.get_qc_data(&id).unwrap().expect("strong QC on 101");
        assert!(qc.is_strong());

        // The same vote relayed again by another peer costs the pool no pairing.
        let (d, d_close) = peer(9104);
        assert_eq!(vp.submit(&d, wire_vote(0), None), VoteSubmit::Queued);
        wait("duplicate processed", &|| vp.queued() == 0);
        std::thread::sleep(Duration::from_millis(20));
        assert!(
            rx.try_recv().is_err(),
            "a duplicate is not handed to the writer"
        );
        assert!(d_close.borrow().is_none());
        assert_eq!(stats.stats().votes_verified, 2);
        assert_eq!(stats.stats().votes_rejected_invalid, 1);
    }
}

#[cfg(test)]
mod prr041_watermark_tests {
    use std::str::FromStr;

    use super::*;

    fn timing(block_interval_ms: u64, blocks_per_round: u32) -> TimingSpec {
        TimingSpec {
            block_interval_ms,
            epoch_ms: 946_684_800_000,
            blocks_per_round,
        }
    }

    fn slot_ts_us(timing: &TimingSpec, slot: u32) -> i64 {
        timing.slot_to_timestamp_us(BlockSlot::new(slot)).unwrap()
    }

    #[test]
    fn consider_max_merges_each_field_independently() {
        let p = Name::from_str("proda").unwrap();
        let other = Name::from_str("prodb").unwrap();
        let max = BlockSlot::new(u32::MAX);
        let mut wms = ProducerWatermarks::default();
        assert_eq!(wms.get(p), None);
        assert!(wms.consider(p, 10, BlockSlot::new(100), BlockSlot::new(90), max));
        // Lower block number, higher slot, lower QC claim: each field keeps its own maximum.
        assert!(wms.consider(p, 9, BlockSlot::new(105), BlockSlot::new(80), max));
        assert_eq!(
            wms.get(p),
            Some(ProducerWatermark {
                block_num: 10,
                slot: BlockSlot::new(105),
                qc_claim_slot: BlockSlot::new(90),
            })
        );
        assert!(wms.consider(p, 12, BlockSlot::new(101), BlockSlot::new(95), max));
        assert_eq!(
            wms.get(p),
            Some(ProducerWatermark {
                block_num: 12,
                slot: BlockSlot::new(105),
                qc_claim_slot: BlockSlot::new(95),
            })
        );
        assert_eq!(wms.get(other), None);
        assert_eq!(wms.entries().len(), 1);
    }

    #[test]
    fn check_refuses_the_same_or_an_earlier_slot_and_an_older_qc_claim() {
        let p = Name::from_str("proda").unwrap();
        let mut wms = ProducerWatermarks::default();
        // Nothing signed yet: anything goes.
        assert_eq!(wms.check(p, BlockSlot::new(1), BlockSlot::ZERO), Ok(()));
        wms.consider(
            p,
            50,
            BlockSlot::new(200),
            BlockSlot::new(190),
            BlockSlot::new(u32::MAX),
        );
        let wm = wms.get(p).unwrap();
        for target in [0, 199, 200] {
            assert_eq!(
                wms.check(p, BlockSlot::new(target), BlockSlot::new(195)),
                Err(WatermarkRefusal::Slot(wm)),
                "slot {target} is at or before the watermark"
            );
        }
        assert_eq!(
            wms.check(p, BlockSlot::new(201), BlockSlot::new(190)),
            Ok(())
        );
        assert_eq!(
            wms.check(p, BlockSlot::new(201), BlockSlot::new(189)),
            Err(WatermarkRefusal::QcClaim(wm))
        );
        assert_eq!(WatermarkRefusal::QcClaim(wm).metric_label(), "qc_claim");
        assert_eq!(WatermarkRefusal::Slot(wm).metric_label(), "watermark");
        // Another local producer is unaffected.
        let q = Name::from_str("prodb").unwrap();
        assert_eq!(wms.check(q, BlockSlot::new(1), BlockSlot::ZERO), Ok(()));
    }

    #[test]
    fn consider_beyond_the_bound_records_nothing() {
        let p = Name::from_str("proda").unwrap();
        let mut wms = ProducerWatermarks::default();
        assert!(!wms.consider(
            p,
            7,
            BlockSlot::new(31),
            BlockSlot::new(1),
            BlockSlot::new(30)
        ));
        assert_eq!(wms.get(p), None);
        assert!(wms.consider(
            p,
            7,
            BlockSlot::new(30),
            BlockSlot::new(1),
            BlockSlot::new(30)
        ));
        assert!(!wms.consider(
            p,
            8,
            BlockSlot::new(40),
            BlockSlot::new(2),
            BlockSlot::new(30)
        ));
        assert_eq!(wms.get(p).unwrap().slot, BlockSlot::new(30));
        assert_eq!(wms.get(p).unwrap().block_num, 7);
    }

    #[test]
    fn signed_slot_ceiling_covers_interval_plus_offset() {
        let t = timing(500, 12);
        let w = 3_000_000u32;
        let off = default_produce_block_offset_us();
        assert_eq!(off, 450_000);
        assert_eq!(
            signed_slot_ceiling(slot_ts_us(&t, w) + 10_000, &t, off),
            BlockSlot::new(w + 1)
        );
        assert_eq!(
            signed_slot_ceiling(slot_ts_us(&t, w) + 100_000, &t, off),
            BlockSlot::new(w + 2)
        );
        let t = timing(200, 30);
        // 200 ms + 450 ms = 3.25 slots.
        assert_eq!(
            signed_slot_ceiling(slot_ts_us(&t, w), &t, off),
            BlockSlot::new(w + 3)
        );
        // A negative offset never shrinks the ceiling below one interval ahead.
        assert_eq!(
            signed_slot_ceiling(slot_ts_us(&t, w), &t, -1_000_000),
            BlockSlot::new(w + 1)
        );
    }

    #[test]
    fn block_from_the_future_uses_spring_clock_skew() {
        let now = 1_000_000_000_000i64;
        assert!(!is_block_from_the_future(now, now));
        assert!(!is_block_from_the_future(
            now + ALLOWED_CLOCK_SKEW_US - 1,
            now
        ));
        assert!(is_block_from_the_future(now + ALLOWED_CLOCK_SKEW_US, now));
        assert!(is_block_from_the_future(now + 16_000_000, now));
    }
}

#[cfg(test)]
mod prr043_step6_tests {
    use std::str::FromStr;

    use antelope_finality::{BlsSecretKey, FinalizerAuthority, FinalizerPolicy};

    use super::*;

    fn mainnet_timing() -> TimingSpec {
        TimingSpec {
            block_interval_ms: 500,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 12,
        }
    }

    fn update(json: &str) -> serde_json::Result<ProducerRuntimeOptionsUpdate> {
        serde_json::from_str(json)
    }

    #[test]
    fn runtime_options_report_and_update_spring_produce_block_offset() {
        let t = mainnet_timing();
        let mut opts = ProducerRuntimeOptions::default();
        let json = serde_json::to_value(&opts).unwrap();
        assert_eq!(json["produce_block_offset_ms"], 450);

        opts.apply_update(&update(r#"{"produce_block_offset_ms":300}"#).unwrap(), &t)
            .unwrap();
        assert_eq!(opts.produce_block_offset_ms, 300);
        // Spring `set_produce_block_offset` range: [0, 12 * 500).
        opts.apply_update(&update(r#"{"produce_block_offset_ms":5999}"#).unwrap(), &t)
            .unwrap();
        assert_eq!(opts.produce_block_offset_ms, 5_999);
        for bad in [
            r#"{"produce_block_offset_ms":6000}"#,
            r#"{"produce_block_offset_ms":-1}"#,
        ] {
            let before = opts.clone();
            assert!(
                opts.apply_update(&update(bad).unwrap(), &t).is_err(),
                "{bad} must be rejected"
            );
            assert_eq!(opts, before);
        }
    }

    #[test]
    fn runtime_options_update_is_atomic() {
        let t = mainnet_timing();
        let mut opts = ProducerRuntimeOptions::default();
        let before = opts.clone();
        // A valid offset with an invalid max_transaction_time changes nothing.
        let err = opts.apply_update(
            &update(r#"{"produce_block_offset_ms":100,"max_transaction_time":0}"#).unwrap(),
            &t,
        );
        assert!(err.is_err());
        assert_eq!(opts, before);
    }

    /// One runtime update carrying both a produce-block offset and a `max_transaction_time`
    /// applies both: the offset follows Spring `set_produce_block_offset` and the transaction
    /// time follows Spring `max-transaction-time`, where a negative value means unlimited
    /// (PRR-043, PRR-012).
    #[test]
    fn runtime_options_update_applies_offset_and_max_transaction_time_together() {
        let t = mainnet_timing();
        let mut opts = ProducerRuntimeOptions::default();
        opts.apply_update(
            &update(r#"{"produce_block_offset_ms":300,"max_transaction_time":-1}"#).unwrap(),
            &t,
        )
        .expect("offset and unlimited max_transaction_time");
        assert_eq!(opts.produce_block_offset_ms, 300);
        assert_eq!(opts.max_transaction_time, -1);

        opts.apply_update(
            &update(r#"{"produce_block_offset_ms":0,"max_transaction_time":45}"#).unwrap(),
            &t,
        )
        .expect("zero offset and a positive max_transaction_time");
        assert_eq!(opts.produce_block_offset_ms, 0);
        assert_eq!(opts.max_transaction_time, 45);

        // A valid unlimited max_transaction_time with an out-of-range offset changes nothing.
        let before = opts.clone();
        assert!(
            opts.apply_update(
                &update(r#"{"produce_block_offset_ms":6000,"max_transaction_time":-1}"#).unwrap(),
                &t,
            )
            .is_err()
        );
        assert_eq!(opts, before);
    }

    #[test]
    fn runtime_options_accept_every_spring_key_and_still_reject_typos() {
        let t = mainnet_timing();
        let spring = update(
            r#"{"max_transaction_time":30,"max_irreversible_block_age":-1,"produce_block_offset_ms":450,"subjective_cpu_leeway_us":0,"greylist_limit":1000}"#,
        )
        .expect("Spring runtime_options payload");
        assert!(spring.ignored_spring_keys().is_empty());
        assert!(spring.deprecated_keys().is_empty());
        let mut opts = ProducerRuntimeOptions::default();
        assert_eq!(
            opts.subjective_cpu_leeway_us,
            Some(antelope_chain::DEFAULT_SUBJECTIVE_CPU_LEEWAY_US)
        );
        opts.apply_update(&spring, &t).unwrap();
        assert_eq!(opts.subjective_cpu_leeway_us, Some(0));
        // Negative `subjective_cpu_leeway_us` is rejected atomically.
        assert!(
            opts.apply_update(
                &update(r#"{"subjective_cpu_leeway_us":-1,"max_transaction_time":50}"#).unwrap(),
                &t,
            )
            .is_err()
        );
        assert_eq!(opts.subjective_cpu_leeway_us, Some(0));
        assert_eq!(
            opts.max_transaction_time,
            ProducerRuntimeOptions::default().max_transaction_time
        );

        // `greylist_limit` accepts `1..=1000` and rejects `0` / `> 1000` atomically.
        opts.apply_update(&update(r#"{"greylist_limit":25}"#).unwrap(), &t)
            .unwrap();
        assert_eq!(opts.greylist_limit, 25);
        assert!(
            opts.apply_update(
                &update(r#"{"greylist_limit":0,"max_transaction_time":50}"#).unwrap(),
                &t,
            )
            .is_err()
        );
        assert_eq!(opts.greylist_limit, 25);
        assert_eq!(
            opts.max_transaction_time,
            ProducerRuntimeOptions::default().max_transaction_time
        );
        assert!(
            opts.apply_update(&update(r#"{"greylist_limit":1001}"#).unwrap(), &t)
                .is_err()
        );
        assert_eq!(opts.greylist_limit, 25);

        assert!(update(r#"{"produce_block_offset":300}"#).is_err());

        let legacy = update(r#"{"cpu_effort_percent":65,"produce_time_offset_us":-1000}"#).unwrap();
        assert_eq!(
            legacy.deprecated_keys(),
            vec!["produce_time_offset_us", "cpu_effort_percent"]
        );
        opts.apply_update(&legacy, &t).unwrap();
        assert_eq!(opts.cpu_effort_percent, 65);
        assert_eq!(opts.produce_time_offset_us, -1_000);
    }

    #[test]
    fn runtime_options_without_offset_deserialize_with_spring_default() {
        let json = serde_json::json!({
            "max_transaction_time": 30,
            "max_irreversible_block_age": -1,
            "produce_time_offset_us": 0,
            "last_block_time_offset_us": 0,
            "max_scheduled_transaction_time_per_block_ms": 100,
            "cpu_effort_percent": 80,
            "last_block_cpu_effort_percent": 80,
        });
        let opts: ProducerRuntimeOptions = serde_json::from_value(json).unwrap();
        assert_eq!(
            opts.produce_block_offset_ms,
            DEFAULT_PRODUCE_BLOCK_OFFSET_MS
        );
    }

    #[test]
    fn startup_offset_is_validated_against_the_chain_timing() {
        let t = mainnet_timing();
        assert_eq!(
            resolve_startup_produce_block_offset_ms(&t, 450).unwrap(),
            450
        );
        assert_eq!(resolve_startup_produce_block_offset_ms(&t, 0).unwrap(), 0);
        assert!(resolve_startup_produce_block_offset_ms(&t, 6_000).is_err());
        // A 4 x 100 ms round is too short for the default: it falls back to 0, an explicit
        // out-of-range value does not.
        let tiny = TimingSpec {
            block_interval_ms: 100,
            epoch_ms: 946_684_800_000,
            blocks_per_round: 4,
        };
        assert_eq!(
            resolve_startup_produce_block_offset_ms(&tiny, 450).unwrap(),
            0
        );
        assert!(resolve_startup_produce_block_offset_ms(&tiny, 400).is_err());
        assert_eq!(
            resolve_startup_produce_block_offset_ms(&tiny, 399).unwrap(),
            399
        );
    }

    // ---------------------------------------------------------------------------------------
    // production-pause-vote-timeout-ms (Spring `production_pause_vote_tracker`)
    // ---------------------------------------------------------------------------------------

    const S: i64 = 1_000_000;
    const T0: i64 = 1_700_000_000 * S;

    fn name(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn policy(descriptions: &[&str]) -> FinalizerPolicy {
        FinalizerPolicy {
            generation: 1,
            threshold: 1,
            finalizers: descriptions
                .iter()
                .enumerate()
                .map(|(i, d)| FinalizerAuthority {
                    description: (*d).to_owned(),
                    weight: 1,
                    public_key: BlsSecretKey::from_seed(
                        format!("prr043-vote-pause-finalizer-{i:02}-seed-padding").as_bytes(),
                    )
                    .unwrap()
                    .public_key(),
                })
                .collect(),
        }
    }

    fn tracker(timeout_ms: u32, descriptions: &[&str]) -> ProductionPauseVoteTracker {
        let producers: HashSet<Name> = [name("proda")].into_iter().collect();
        let mut t = ProductionPauseVoteTracker::new(&producers, timeout_ms);
        t.update_active_finalizers(&policy(descriptions), None);
        t
    }

    #[test]
    fn vote_pause_is_disabled_by_zero_timeout_or_no_producer_and_inactive_before_blocks() {
        let producers: HashSet<Name> = [name("proda")].into_iter().collect();
        let mut zero = ProductionPauseVoteTracker::new(&producers, 0);
        zero.update_active_finalizers(&policy(&["other"]), None);
        zero.record_received_block(T0, T0);
        assert_eq!(zero.mode(), VoteTrackMode::Disabled);
        assert_eq!(zero.check_pause_status(T0 + 60 * S), None);

        let mut none = ProductionPauseVoteTracker::new(&HashSet::new(), 6_000);
        none.update_active_finalizers(&policy(&["other"]), None);
        none.record_received_block(T0, T0);
        assert_eq!(none.check_pause_status(T0 + 60 * S), None);

        // Enabled, but no Savanna block yet: nothing is tracked.
        let mut inactive = ProductionPauseVoteTracker::new(&producers, 6_000);
        assert_eq!(inactive.mode(), VoteTrackMode::Inactive);
        inactive.record_received_block(T0, T0);
        assert_eq!(inactive.check_pause_status(T0 + 60 * S), None);
    }

    #[test]
    fn vote_pause_mode_follows_finalizer_descriptions() {
        assert_eq!(
            tracker(6_000, &["fin1", "fin2"]).mode(),
            VoteTrackMode::OnlyOtherVotes
        );
        assert_eq!(
            tracker(6_000, &["proda"]).mode(),
            VoteTrackMode::OnlyProducerVotes
        );
        assert_eq!(
            tracker(6_000, &["proda", "fin2"]).mode(),
            VoteTrackMode::AllVotes
        );
        // The pending policy completes the active one.
        let producers: HashSet<Name> = [name("proda")].into_iter().collect();
        let mut t = ProductionPauseVoteTracker::new(&producers, 6_000);
        t.update_active_finalizers(&policy(&["proda"]), Some(&policy(&["fin2"])));
        assert_eq!(t.mode(), VoteTrackMode::AllVotes);
    }

    #[test]
    fn vote_pause_pauses_when_no_vote_follows_a_block_within_the_timeout() {
        let mut t = tracker(6_000, &["fin1", "fin2"]);
        t.record_received_block(T0, T0);
        assert_eq!(t.check_pause_status(T0 + 6 * S), None);
        let paused = t.check_pause_status(T0 + 6 * S + 1).expect("paused");
        assert_eq!(paused.reason, VotePauseReason::OldOtherVote);
        assert_eq!(paused.other.conflict_block_us, Some(T0));
        assert_eq!(paused.other.latest_vote_us, 0);

        // A validated vote from another finalizer lifts it.
        t.on_vote(T0 + 7 * S, "fin1");
        assert_eq!(t.check_pause_status(T0 + 7 * S), None);
        // A later block opens a new window; blocks within the 1 s tolerance of the vote do not.
        t.record_received_block(T0 + 7 * S + 900_000, T0 + 8 * S);
        assert_eq!(t.check_pause_status(T0 + 20 * S), None);
        t.record_received_block(T0 + 9 * S, T0 + 9 * S);
        assert_eq!(t.check_pause_status(T0 + 15 * S), None);
        assert!(t.check_pause_status(T0 + 15 * S + 1).is_some());
    }

    #[test]
    fn vote_pause_counts_a_late_block_at_its_timestamp() {
        let mut t = tracker(6_000, &["fin1"]);
        t.on_vote(T0, "fin1");
        // Received at T0 + 30 s, but its timestamp is T0 + 5 s: the window starts at T0 + 5 s.
        t.record_received_block(T0 + 30 * S, T0 + 5 * S);
        let paused = t.check_pause_status(T0 + 30 * S).expect("paused");
        assert_eq!(paused.other.conflict_block_us, Some(T0 + 5 * S));
        // The earliest block after the vote is kept.
        t.record_received_block(T0 + 31 * S, T0 + 31 * S);
        assert_eq!(
            t.check_pause_status(T0 + 40 * S)
                .unwrap()
                .other
                .conflict_block_us,
            Some(T0 + 5 * S)
        );
    }

    #[test]
    fn vote_pause_classifies_votes_by_finalizer_description() {
        // Only producer finalizers: other finalizers' votes do not lift a producer pause.
        let mut t = tracker(1_000, &["proda"]);
        t.record_received_block(T0, T0);
        t.on_vote(T0 + 2 * S, "fin1");
        let paused = t.check_pause_status(T0 + 2 * S).expect("paused");
        assert_eq!(paused.reason, VotePauseReason::OldProducerVote);
        t.on_vote(T0 + 2 * S, "proda");
        assert_eq!(t.check_pause_status(T0 + 2 * S), None);

        // Both classes checked: each needs its own vote.
        let mut t = tracker(1_000, &["proda", "fin1"]);
        t.record_received_block(T0, T0);
        assert_eq!(
            t.check_pause_status(T0 + 2 * S).unwrap().reason,
            VotePauseReason::OldVotes
        );
        t.on_vote(T0 + 2 * S, "proda");
        assert_eq!(
            t.check_pause_status(T0 + 2 * S).unwrap().reason,
            VotePauseReason::OldOtherVote
        );
        t.on_vote(T0 + 2 * S, "fin1");
        assert_eq!(t.check_pause_status(T0 + 2 * S), None);

        // A description that is not a producer name (longer than 12 characters) counts for
        // both, as in Spring.
        let mut t = tracker(1_000, &["proda", "fin1"]);
        t.record_received_block(T0, T0);
        t.on_vote(T0 + 2 * S, "finalizer-number-one");
        assert_eq!(t.check_pause_status(T0 + 2 * S), None);
    }

    #[test]
    fn vote_pause_force_unpause_and_mode_change_forget_blocks() {
        let mut t = tracker(1_000, &["fin1"]);
        t.record_received_block(T0, T0);
        assert!(t.check_pause_status(T0 + 2 * S).is_some());
        t.force_unpause();
        assert_eq!(t.check_pause_status(T0 + 2 * S), None);
        // The next block re-arms the timeout.
        t.record_received_block(T0 + 2 * S, T0 + 2 * S);
        assert!(t.check_pause_status(T0 + 3 * S + 1).is_some());
        // A finalizer policy change resets it as well.
        t.update_active_finalizers(&policy(&["proda", "fin1"]), None);
        assert_eq!(t.mode(), VoteTrackMode::AllVotes);
        assert_eq!(t.check_pause_status(T0 + 3 * S + 1), None);
    }
}
