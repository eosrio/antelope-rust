//! Layer 5 CLI definitions and dispatch for `antelope-node`, exposed via [`run`].
//!
//! All chain specs, snapshot paths, peer endpoints, RPC URLs, and data directories are
//! provided strictly via CLI flags (or environment variables); zero environment-specific
//! paths, hostnames, or IP addresses are compiled into the binary.
//!
//! Profile modules are registered **once** at startup inside [`run`] to build an immutable
//! [`ProfileRegistry`]. Every subcommand that loads a [`ChainSpec`] resolves it through that
//! registry before touching disk or binding any listener.

use std::io::IsTerminal;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::block_log::{BlockLogFormat, BlockLogRepairOptions, repair_block_log};
use crate::config::{
    ConfigBackend, ConfigEngine, ConfigStorageFormat, DEFAULT_IO_TIMEOUT_SECS,
    DEFAULT_SHIP_ZLIB_LEVEL, DEFAULT_STORAGE_STRIDE, NodeConfigFile, ResolvedRunOptions,
    RunCliOverrides, ShipRetainBlocks, resolve_run_options_with_registry,
};
use crate::disk_guard::{
    DEFAULT_DISK_CHECK_INTERVAL_SECS, DEFAULT_MAX_DISK_USAGE_PCT, DEFAULT_MIN_FREE_DISK_GB,
    DiskGuardConfig, DiskGuardRole, DiskSpaceProber, OsDiskSpaceProber, PeriodicDiskGuard,
    collect_output_targets,
};
use crate::genesis::{
    InitGenesisReport, load_and_resolve_genesis, write_genesis_v8_snapshot_atomic,
};
use crate::light_client::{self, LightClientConfig, LightClientRunOptions};
use crate::logging::{
    self, DEFAULT_LOG_FILTER, DEFAULT_LOG_MAX_FILES, DEFAULT_LOG_MAX_SIZE_MB, LOG_FILTER_ENV,
    LogConfig, LogFormat, LogRotation, NodeStatusLogLine, ProducedBlockLogMode,
};
use crate::manifest::{
    default_manifest_path, load_mldsa_signing_key_from_provider_file, sign_artifact_file,
    verify_artifact_manifest_file, write_manifest_file,
};
use crate::node_runtime::{NodeRuntime, NodeRuntimeConfig};
use crate::p2p::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_SYNC_BATCH_SIZE};
use crate::producer::{
    DEFAULT_DRAIN_MIN_QUIET_SECONDS, ProducerDrainRequest, ProducerDrainState, ProducerDrainStatus,
    ProducerNodeConfig, ProducerRuntimeOptions, current_unix_us,
};
use crate::profile_registry::{NodeProfileConfigView, ProfileModule, ProfileRegistry};
use crate::progress::{DEFAULT_PROGRESS_INTERVAL, ProgressReporter};
use crate::repack::{
    DEFAULT_REPACK_ZSTD_LEVEL, RepackBlocksOptions, RepackFormat, RepackReport, RepackShipOptions,
    RepackVerifyMode, repack_blocks_with_progress, repack_blocks_with_progress_and_jobs,
    repack_ship_with_progress, repack_ship_with_progress_and_jobs,
};
use crate::replay::{self, ReplayBackendKind, ReplayConfig, ReplaySource};
use crate::shadow::{self, ShadowConfig, ShadowTableCheck};
use crate::ship_diff::{
    DEFAULT_SHIP_DIFF_MAX_FRAME_BYTES, DEFAULT_SHIP_DIFF_MAX_IN_FLIGHT,
    DEFAULT_SHIP_DIFF_MAX_MESSAGE_BYTES, DEFAULT_SHIP_DIFF_MAX_REPORTED, ShipDiffConfig,
    run_ship_diff,
};
use crate::ship_store::{ShipRepairOptions, ShipStorageFormat, ShipStreamMask, repair_ship_store};
use crate::zstd_segment::DEFAULT_FRAME_BLOCKS;
use antelope_chain::{ExecutionTier, ProtocolFeature};
use antelope_crypto::{
    FnDsa512SecretKey, FnDsa1024SecretKey, LmotsParam, LmsParamSet, LmsSecretState, LmsTreeParam,
    MlDsa65SecretKey, MlDsaSecretKey, PrivateKey, bls_pop_prove, bls_public_key_from_secret,
    bls_public_key_to_str, bls_secret_key_from_seed, bls_secret_key_to_str, bls_signature_to_str,
    bls_verify_pop, fndsa512_verify_pop, fndsa1024_verify_pop, format_ecdsa_public_key,
    lms_verify_pop, mldsa_verify_pop, mldsa65_verify_pop,
};
use antelope_finality::QuorumThresholds;
use antelope_primitives::{Checksum256, Name};
use antelope_snapshot::SnapshotVersion;
use anyhow::{Context, Result, bail};
use clap::{Args, Parser, Subcommand, ValueEnum};
use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;
use tracing_subscriber::util::SubscriberInitExt;
use zeroize::Zeroizing;

/// Operating mode for top-level legacy scaffold invocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NodeMode {
    /// Offline snapshot-forward block-log / SHiP replay verification.
    Replay,
    /// Phase 1 Savanna header, QC, and policy-transition light client.
    LightClient,
    /// Full validating node (Phase 2+).
    Validate,
}

/// Subcommands supported by `antelope-node`.
#[derive(Debug, Subcommand)]
pub enum Commands {
    /// Run the Phase 1 Savanna finality light client over Antelope P2P (or auxiliary HTTP RPC).
    LightClient(LightClientArgs),
    /// Run the Phase 2 validating-node snapshot-forward replay with Layer 4 SHiP & Layer 5 snapshot oracles.
    Replay(ReplayArgs),
    /// Run a full validating node serving Antelope P2P, off-thread HTTP Chain API, SHiP v1 WebSocket, and atomic snapshots.
    Run(Box<RunNodeArgs>),
    /// Follow a live public Savanna chain over P2P and cross-check live outputs & state against a reference nodeos RPC.
    Shadow(ShadowArgs),
    /// Generate CSPRNG Antelope classical (`k1`/`r1`/`bls`) or post-quantum (`mldsa`/`mldsa65`/`fndsa512`/`fndsa1024`/`lms`) keys + PoP.
    Keygen(KeygenArgs),
    /// Provision a delegated BP peering credential offline.
    #[command(subcommand)]
    BpPeering(crate::bp_peering::cert_cli::BpPeeringCommand),
    /// Inspect P2P topology gossip and deterministic producer schedule recommendations.
    #[command(subcommand)]
    Topology(crate::topology::cli::TopologyCommand),
    /// Build a deterministic Spring v8 Savanna genesis snapshot (`#1`) from a Spring-compatible `genesis.json`.
    InitGenesis(InitGenesisArgs),
    /// Sign or verify Spring v8 snapshots and release artifacts with FIPS 204 ML-DSA-87 manifests.
    Snapshot(SnapshotArgs),
    /// Trigger or inspect a zero-missed-blocks graceful producer drain before upgrading a running node.
    Drain(DrainArgs),
    /// Run a lightweight stateless-chain `[ha_mesh]` quorum witness daemon (~8 MiB RAM).
    Witness(WitnessArgs),
    /// Manage `[ha_mesh]` identities, cluster quorum status, and zero-missed-blocks leadership handoff.
    Ha(HaArgs),
    /// Inspect or sync signed blocks, or maintain an offline block log.
    Blocks(BlocksArgs),
    /// State History (SHiP) archive maintenance and live dual-client diff commands.
    Ship(ShipArgs),
}

/// CLI selector for `[blocks].format` and `[ship].format` in `antelope-node run`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum StorageFormatArg {
    /// Auto-detect existing on-disk format (defaults to `native-v2` on empty directory).
    #[value(name = "auto")]
    Auto,
    /// Legacy single-file CRC-32 `antelope-rust` format (`ANTBLKLG` / `ANTSHIPL`).
    #[value(name = "native-v1")]
    NativeV1,
    /// Multi-TB 64-block columnar Zstd stride-segment format (`ANTBLKZ2` / `ANTSHPZ2`).
    #[value(name = "native-v2")]
    NativeV2,
    /// Drop-in `AntelopeIO/spring` format (`blocks.log` v1/v2/v3 or 3-catalog `state-history/`).
    #[value(name = "spring")]
    Spring,
    /// Zero-copy hybrid migration (RO Spring `<= cutoff` + RW `native-v2` `> cutoff`).
    #[value(name = "hybrid")]
    Hybrid,
}

impl From<StorageFormatArg> for ConfigStorageFormat {
    fn from(value: StorageFormatArg) -> Self {
        match value {
            StorageFormatArg::Auto => Self::Auto,
            StorageFormatArg::NativeV1 => Self::NativeV1,
            StorageFormatArg::NativeV2 => Self::NativeV2,
            StorageFormatArg::Spring => Self::Spring,
            StorageFormatArg::Hybrid => Self::Hybrid,
        }
    }
}

/// CLI selector for `--from` source format in `blocks repack` / `ship repack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RepackSourceFormatArg {
    /// Automatically detect source format from on-disk magic headers.
    #[value(name = "auto")]
    Auto,
    /// Legacy single-file CRC-32 `antelope-rust` format (`ANTBLKLG` / `ANTSHIPL`).
    #[value(name = "native-v1")]
    NativeV1,
    /// Multi-TB 64-block columnar Zstd stride-segment format (`ANTBLKZ2` / `ANTSHPZ2`).
    #[value(name = "native-v2")]
    NativeV2,
    /// Drop-in `AntelopeIO/spring` format (`blocks.log` v1/v2/v3 or 3-catalog `state-history/`).
    #[value(name = "spring")]
    Spring,
}

impl From<RepackSourceFormatArg> for RepackFormat {
    fn from(value: RepackSourceFormatArg) -> Self {
        match value {
            RepackSourceFormatArg::Auto => Self::Auto,
            RepackSourceFormatArg::NativeV1 => Self::NativeV1,
            RepackSourceFormatArg::NativeV2 => Self::NativeV2,
            RepackSourceFormatArg::Spring => Self::Spring,
        }
    }
}

/// CLI selector for `--to` destination format in `blocks repack` / `ship repack`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RepackTargetFormatArg {
    /// Legacy single-file CRC-32 `antelope-rust` format (`ANTBLKLG` / `ANTSHIPL`).
    #[value(name = "native-v1")]
    NativeV1,
    /// Multi-TB 64-block columnar Zstd stride-segment format (`ANTBLKZ2` / `ANTSHPZ2`).
    #[value(name = "native-v2")]
    NativeV2,
    /// Drop-in `AntelopeIO/spring` format (`blocks.log` v3 or 3-catalog `state-history/`).
    #[value(name = "spring")]
    Spring,
}

impl From<RepackTargetFormatArg> for RepackFormat {
    fn from(value: RepackTargetFormatArg) -> Self {
        match value {
            RepackTargetFormatArg::NativeV1 => Self::NativeV1,
            RepackTargetFormatArg::NativeV2 => Self::NativeV2,
            RepackTargetFormatArg::Spring => Self::Spring,
        }
    }
}

/// CLI arguments for `antelope-node blocks`.
#[derive(Debug, Args)]
pub struct BlocksArgs {
    /// Block synchronization, inspection, or maintenance command.
    #[command(subcommand)]
    pub command: BlocksCommands,
}

/// Subcommands under `antelope-node blocks`.
#[derive(Debug, Subcommand)]
pub enum BlocksCommands {
    /// Decode one unframed FC signed block and check the transaction root (not producer signatures or QCs).
    Inspect {
        /// Chain spec of the network the block belongs to.
        #[arg(long, alias = "spec")]
        chain_spec: PathBuf,
        /// Binary FC signed block without P2P or block-log framing.
        input: PathBuf,
    },
    /// Streamingly convert and optionally verify a block-log directory across storage formats.
    Repack(BlocksRepackArgs),
    /// Back up, then repair a block log that fails to open because of corruption deeper than a
    /// torn tail (truncates at the first unreadable record; the node must be stopped).
    Repair(BlocksRepairArgs),
}

/// CLI arguments for `antelope-node blocks repair`.
#[derive(Debug, Args)]
pub struct BlocksRepairArgs {
    /// Node data directory; the block log repaired is `<DATA_DIR>/blocks`.
    #[arg(long, value_name = "DIR", required_unless_present = "blocks_dir")]
    pub data_dir: Option<PathBuf>,

    /// Explicit block log directory (instead of `<DATA_DIR>/blocks`).
    #[arg(long, value_name = "DIR", conflicts_with = "data_dir")]
    pub blocks_dir: Option<PathBuf>,

    /// Expected on-disk format (`auto`, `native-v1`, `native-v2`, `spring`, or `hybrid`).
    #[arg(long, value_enum, default_value_t = StorageFormatArg::Auto)]
    pub format: StorageFormatArg,

    /// Retained-segment directory, if the node is configured with one.
    #[arg(long, value_name = "DIR")]
    pub retained_dir: Option<PathBuf>,

    /// Segment rotation stride the node is configured with (default: `1_000_000`).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_STORAGE_STRIDE)]
    pub stride: u32,

    /// Directory for copies of the original files (default: sibling `<blocks>-repair-<unix_ms>`;
    /// must not exist yet).
    #[arg(long, value_name = "DIR")]
    pub backup_dir: Option<PathBuf>,

    /// Optional chain specification TOML; when provided, verifies the block log's persisted
    /// identity (`profile_id`, module metadata, and `chain_id`) before creating any backup
    /// directory or truncating files.
    #[arg(long, value_name = "PATH")]
    pub spec: Option<PathBuf>,

    /// Optional 64-character hex chain ID; when provided without `--spec`, verifies built-in
    /// Spring identity for this chain ID before creating any backup or truncating files. When
    /// combined with `--spec`, must match the spec's non-zero `chain_id`.
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Emit machine-readable JSON summary on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

impl BlocksRepairArgs {
    /// Builds library repair options from the CLI arguments using the stock built-in Spring
    /// profile registry.
    pub fn to_options(&self) -> Result<BlockLogRepairOptions> {
        self.to_options_with_registry(&ProfileRegistry::builtin_spring_only())
    }

    /// Builds library repair options from the CLI arguments, resolving any explicit `--spec`
    /// strictly through `registry` into an expected canonical [`antelope_primitives::PersistedIdentity`].
    pub fn to_options_with_registry(
        &self,
        registry: &ProfileRegistry<'_>,
    ) -> Result<BlockLogRepairOptions> {
        let dir = match (&self.blocks_dir, &self.data_dir) {
            (Some(blocks), _) => blocks.clone(),
            (None, Some(data)) => data.join("blocks"),
            (None, None) => PathBuf::from("node-data").join("blocks"),
        };
        let cli_chain_id = match self.chain_id.as_deref() {
            Some(raw) => {
                let parsed = Checksum256::from_str(raw.trim()).with_context(|| {
                    format!("invalid --chain-id '{raw}' (expected 64 hex chars)")
                })?;
                if parsed.is_zero() {
                    bail!("--chain-id must be non-zero");
                }
                Some(parsed)
            }
            None => None,
        };
        let expected_identity = match (&self.spec, cli_chain_id) {
            (Some(spec_path), maybe_cli_cid) => {
                let (spec, resolved_profile) = registry.load_and_resolve_spec(spec_path)?;
                let chain_id = match (spec.network.chain_id.is_zero(), maybe_cli_cid) {
                    (false, Some(cli_cid)) => {
                        if spec.network.chain_id != cli_cid {
                            bail!(
                                "--chain-id {cli_cid} disagrees with --spec {} chain_id {}",
                                spec_path.display(),
                                spec.network.chain_id
                            );
                        }
                        cli_cid
                    }
                    (false, None) => spec.network.chain_id,
                    (true, Some(cli_cid)) => cli_cid,
                    (true, None) => {
                        bail!(
                            "--spec {} has zero chain_id; pass --chain-id <HEX> alongside --spec",
                            spec_path.display()
                        );
                    }
                };
                let id = resolved_profile.persisted_identity(chain_id);
                id.validate()
                    .map_err(|e| anyhow::anyhow!("invalid expected block log identity: {e}"))?;
                Some(id)
            }
            (None, Some(cli_cid)) => {
                let id = registry.builtin_spring().persisted_identity(cli_cid);
                id.validate()
                    .map_err(|e| anyhow::anyhow!("invalid expected block log identity: {e}"))?;
                Some(id)
            }
            (None, None) => None,
        };
        Ok(BlockLogRepairOptions {
            dir,
            format: match self.format {
                StorageFormatArg::Auto => BlockLogFormat::Auto,
                StorageFormatArg::NativeV1 => BlockLogFormat::NativeV1,
                StorageFormatArg::NativeV2 => BlockLogFormat::NativeV2,
                StorageFormatArg::Spring => BlockLogFormat::Spring,
                StorageFormatArg::Hybrid => BlockLogFormat::Hybrid,
            },
            retained_dir: self.retained_dir.clone(),
            stride: self.stride,
            backup_dir: self.backup_dir.clone(),
            expected_identity,
        })
    }
}

/// Shared CLI arguments for the proactive disk free-space guard on bulk write subcommands
/// (`replay`, `ship backfill`, `ship repack`, `blocks repack`, `snapshot sign`).
#[derive(Debug, Clone, Args, Default)]
pub struct DiskGuardCliArgs {
    /// Maximum filesystem usage percentage before aborting (`0.0..<100.0`, default: `98.0`; `0`
    /// disables percentage check).
    #[arg(long, value_name = "PCT")]
    pub max_disk_usage_pct: Option<f64>,

    /// Minimum free filesystem space floor in GiB before aborting (`>= 0.0`, default: `4.0`; `0`
    /// disables GiB floor).
    #[arg(long, value_name = "GB")]
    pub min_free_disk_gb: Option<f64>,

    /// Background polling interval in seconds for the proactive disk free-space guard (`1..=3600`,
    /// default: `10`).
    #[arg(long, value_name = "SECS")]
    pub disk_check_interval_secs: Option<u64>,
}

impl DiskGuardCliArgs {
    /// Resolves CLI flags against [`DiskGuardConfig::default`] (`98.0%`, `4.0` GiB, `10` s) and
    /// validates exact bounds (`0.0..<100.0`, `>= 0.0`, `1..=3600`).
    pub fn resolve_disk_guard_config(&self) -> Result<DiskGuardConfig> {
        let normalize_zero = |v: f64| if v == 0.0 { 0.0 } else { v };
        let cfg = DiskGuardConfig {
            max_disk_usage_pct: normalize_zero(
                self.max_disk_usage_pct
                    .unwrap_or(DEFAULT_MAX_DISK_USAGE_PCT),
            ),
            min_free_disk_gb: normalize_zero(
                self.min_free_disk_gb.unwrap_or(DEFAULT_MIN_FREE_DISK_GB),
            ),
            check_interval_secs: self
                .disk_check_interval_secs
                .unwrap_or(DEFAULT_DISK_CHECK_INTERVAL_SECS),
        };
        cfg.validate()?;
        Ok(cfg)
    }
}

/// CLI arguments for `antelope-node blocks repack`.
#[derive(Debug, Args)]
pub struct BlocksRepackArgs {
    /// Source block-log directory (opened strictly read-only).
    #[arg(long, value_name = "DIR")]
    pub src: PathBuf,

    /// Destination block-log directory (must not exist yet or must be empty).
    #[arg(long, value_name = "DIR")]
    pub dst: PathBuf,

    /// Target destination storage format (`native-v2`, `spring`, or `native-v1`).
    #[arg(long, value_enum)]
    pub to: RepackTargetFormatArg,

    /// Source storage format (`auto`, `native-v1`, `native-v2`, or `spring`; default: `auto`).
    #[arg(long, value_enum, default_value_t = RepackSourceFormatArg::Auto)]
    pub from: RepackSourceFormatArg,

    /// Optional inclusive start block number to slice from the source archive.
    #[arg(long, value_name = "N")]
    pub from_block: Option<u32>,

    /// Optional inclusive end block number to slice from the source archive.
    #[arg(long, value_name = "N")]
    pub to_block: Option<u32>,

    /// Segment rotation stride in blocks (`0` = single unrotated file; default: `1_000_000`).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_STORAGE_STRIDE)]
    pub stride: u32,

    /// Optional cap on retained rotated destination segments (`None` = unlimited).
    #[arg(long, value_name = "N")]
    pub max_retained_files: Option<u32>,

    /// Optional cold archive directory for evicted rotated destination segments.
    #[arg(long, value_name = "DIR")]
    pub archive_dir: Option<PathBuf>,

    /// Optional 64-character hex chain ID (embedded/verified in Spring v3 `blocks.log` preambles).
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Zstd compression level (`0..=19`, default: `3`) for `native-v2` output (`0` = uncompressed
    /// RFC 8878 frame, `1` = fastest, `3` = balanced default, `6..=9` = higher compression).
    #[arg(long, value_name = "0..19", default_value_t = DEFAULT_REPACK_ZSTD_LEVEL)]
    pub zstd_level: u8,

    /// Blocks grouped per columnar Zstd chunk (`1..=1024`, power of 2, default: `64`) for
    /// `native-v2` output. Larger values (e.g. `256` or `512`) improve compression ratio with
    /// slightly coarser random-access granularity.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_FRAME_BLOCKS)]
    pub frame_blocks: u32,

    /// Post-repack check.
    ///
    /// Bare `--verify` (or `--verify=digest`) hashes the bytes read during conversion into
    /// stride-clipped windows and phase 2 reads only `--dst`. `--verify=full` re-reads `--src`
    /// and `--dst` independently. Digest checks the destination against what was read; full also
    /// re-checks the source.
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        num_args = 0..=1,
        default_missing_value = "digest",
        require_equals = true
    )]
    pub verify: Option<RepackVerifyArg>,

    /// Resume an interrupted repack whose `.antelope.repack.incomplete` v2 marker matches this
    /// source and configuration, truncating strictly to the last durable watermark and verifying
    /// the tail segment before appending.
    #[arg(long, default_value_t = false)]
    pub resume: bool,

    /// Worker threads for offline conversion and verification (`0` = auto; clamped to 64).
    /// Memory is bounded by a byte budget (512 MiB to 2 GiB for records) plus compressed chunks
    /// (roughly the same budget again, not multiplied by N). NativeV2 destinations always use
    /// the bulk write path and worker pipeline.
    #[arg(long, value_name = "N", default_value_t = 1)]
    pub jobs: u32,

    /// Emit machine-readable JSON summary on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Proactive disk free-space guard flags.
    #[command(flatten)]
    pub disk_guard: DiskGuardCliArgs,
}

/// CLI arguments for `antelope-node ship`.
#[derive(Debug, Args)]
pub struct ShipArgs {
    /// State History (SHiP) maintenance or live diff subcommand.
    #[command(subcommand)]
    pub command: ShipCommands,
}

/// Subcommands under `antelope-node ship`.
#[derive(Debug, Subcommand)]
pub enum ShipCommands {
    /// Replay a finalized block log from plain Spring genesis into a fresh native-v2 SHiP segment.
    Backfill(ShipBackfillArgs),
    /// Streamingly convert and optionally verify a SHiP archive directory across storage formats.
    Repack(ShipRepackArgs),
    /// Live dual-client Spring vs. Rust SHiP v1 shadow comparator (exit 0 = identical, 1 = divergence, 2 = error).
    Diff(ShipDiffArgs),
    /// Back up, then repair a SHiP history directory that fails to open because of corruption
    /// deeper than a torn tail (truncates at the first unreadable record; the node must be
    /// stopped).
    Repair(ShipRepairArgs),
}

/// CLI arguments for `antelope-node ship backfill`.
#[derive(Debug, Args)]
pub struct ShipBackfillArgs {
    /// Chain specification TOML.
    #[arg(long)]
    pub chain_spec: PathBuf,
    /// Original plain Spring genesis.json.
    #[arg(long)]
    pub genesis_json: PathBuf,
    /// Read-only finalized block log directory, with history from block #1.
    #[arg(long)]
    pub blocks_dir: PathBuf,
    /// Override the block log's retained segment directory.
    #[arg(long)]
    pub blocks_retained_dir: Option<PathBuf>,
    /// SHiP output directory. Its parent must exist and this directory must be new.
    #[arg(long)]
    pub ship_dir: PathBuf,
    /// Inclusive last block to replay. Also sets the SHiP segment stride.
    #[arg(long)]
    pub stop_block: u32,
    /// WASM execution tier.
    #[arg(long, value_enum, default_value = "wasmi")]
    pub engine: ReplayEngineArg,
    /// Omit transaction and action traces, matching run --no-ship-trace-history.
    #[arg(long)]
    pub no_ship_trace_history: bool,
    /// Omit table deltas, matching run --no-ship-chain-state-history.
    #[arg(long)]
    pub no_ship_chain_state_history: bool,
    /// Include Savanna finality data (default: true).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub finality_data_history: Option<bool>,
    /// Include detailed action trace fields. Match the existing SHiP archive setting.
    #[arg(long)]
    pub trace_history_debug_mode: bool,

    /// Proactive disk free-space guard flags.
    #[command(flatten)]
    pub disk_guard: DiskGuardCliArgs,
}

impl ShipBackfillArgs {
    fn streams(&self) -> ShipStreamMask {
        ShipStreamMask {
            raw_block: true,
            traces: !self.no_ship_trace_history,
            deltas: !self.no_ship_chain_state_history,
            finality_data: self.finality_data_history.unwrap_or(true),
        }
    }
}

/// CLI arguments for `antelope-node ship repair`.
#[derive(Debug, Args)]
pub struct ShipRepairArgs {
    /// SHiP history directory to repair (the node's `ship_dir`).
    #[arg(long, value_name = "DIR")]
    pub ship_dir: PathBuf,

    /// Expected on-disk format (`auto`, `native-v1`, `native-v2`, `spring`, or `hybrid`).
    #[arg(long, value_enum, default_value_t = StorageFormatArg::Auto)]
    pub format: StorageFormatArg,

    /// Retained-segment directory, if the node is configured with one.
    #[arg(long, value_name = "DIR")]
    pub retained_dir: Option<PathBuf>,

    /// Segment rotation stride the node is configured with (default: `1_000_000`).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_STORAGE_STRIDE)]
    pub stride: u32,

    /// Directory for copies of the original files (default: sibling
    /// `<ship_dir>-repair-<unix_ms>`; must not exist yet).
    #[arg(long, value_name = "DIR")]
    pub backup_dir: Option<PathBuf>,

    /// Emit machine-readable JSON summary on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

impl ShipRepairArgs {
    /// Builds library repair options from the CLI arguments.
    #[must_use]
    pub fn to_options(&self) -> ShipRepairOptions {
        ShipRepairOptions {
            dir: self.ship_dir.clone(),
            format: match self.format {
                StorageFormatArg::Auto => ShipStorageFormat::Auto,
                StorageFormatArg::NativeV1 => ShipStorageFormat::NativeV1,
                StorageFormatArg::NativeV2 => ShipStorageFormat::NativeV2,
                StorageFormatArg::Spring => ShipStorageFormat::Spring,
                StorageFormatArg::Hybrid => ShipStorageFormat::Hybrid,
            },
            retained_dir: self.retained_dir.clone(),
            stride: self.stride,
            backup_dir: self.backup_dir.clone(),
        }
    }
}

/// CLI arguments for `antelope-node ship diff`.
///
/// Streams the same `get_blocks_request_v1` window from a reference Spring `nodeos` SHiP
/// endpoint and an `antelope-node` SHiP endpoint, and compares every aligned block
/// byte-for-byte across `this_block`, `prev_block`, `block`, `traces`, `deltas`, and
/// `finality_data`. Stream flags default to `true` and accept `--fetch-traces=false`.
#[derive(Debug, Args)]
pub struct ShipDiffArgs {
    /// Reference Spring `nodeos` SHiP WebSocket endpoint (e.g. `ws://127.0.0.1:8080`).
    #[arg(long, value_name = "WS_URL")]
    pub spring: String,

    /// `antelope-node` SHiP WebSocket endpoint (e.g. `ws://127.0.0.1:18080`).
    #[arg(long, value_name = "WS_URL")]
    pub rust: String,

    /// Inclusive first block (default: first block of the overlapping available range).
    #[arg(long, value_name = "N")]
    pub start: Option<u32>,

    /// Exclusive end block (SHiP `end_block_num`; default: end of the overlap at status time).
    #[arg(long, value_name = "N", conflicts_with = "count")]
    pub end: Option<u32>,

    /// Number of blocks to compare starting at `--start`.
    #[arg(long, value_name = "N")]
    pub count: Option<u32>,

    /// Only stream blocks at or below each endpoint's LIB (recommended for CI gates).
    #[arg(long, default_value_t = false)]
    pub irreversible_only: bool,

    /// Request and compare `signed_block` bytes.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true, action = clap::ArgAction::Set)]
    pub fetch_block: bool,

    /// Request and compare `transaction_trace[]` bytes.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true, action = clap::ArgAction::Set)]
    pub fetch_traces: bool,

    /// Request and compare `table_delta[]` bytes.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true, action = clap::ArgAction::Set)]
    pub fetch_deltas: bool,

    /// Request and compare Savanna `finality_data` bytes.
    #[arg(long, default_value_t = true, num_args = 0..=1, default_missing_value = "true", require_equals = true, action = clap::ArgAction::Set)]
    pub fetch_finality_data: bool,

    /// Use `get_status_request_v0` / `get_blocks_request_v0` (no `finality_data`).
    #[arg(long, default_value_t = false)]
    pub no_finality: bool,

    /// Per-endpoint `max_messages_in_flight` credit window.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_SHIP_DIFF_MAX_IN_FLIGHT)]
    pub max_in_flight: u32,

    /// Stop at the first divergent block.
    #[arg(long, default_value_t = false)]
    pub fail_fast: bool,

    /// Per-operation socket timeout in seconds (connect, handshake, each receive).
    #[arg(long, value_name = "SECONDS", default_value_t = 30)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming SHiP frame size in bytes; larger fragmented messages are
    /// spilled to `--spill-dir` instead of memory.
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_SHIP_DIFF_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum accepted reassembled SHiP message size in bytes (e.g. Spring's initial
    /// full-state entry, sent as one fragmented message).
    #[arg(long, value_name = "BYTES", default_value_t = DEFAULT_SHIP_DIFF_MAX_MESSAGE_BYTES)]
    pub max_message_bytes: u64,

    /// Explicit operator-mapped directory for oversized SHiP WebSocket message spill files
    /// (stored inside `<spill-dir>/.ws-spill`; never falls back to the OS temp directory).
    #[arg(long, alias = "temp-dir", value_name = "DIR")]
    pub spill_dir: Option<PathBuf>,

    /// Cap on fully-detailed divergences kept in the report (counts stay exact).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_SHIP_DIFF_MAX_REPORTED)]
    pub max_reported_divergences: usize,

    /// Write the machine-readable JSON report to this path (`-` = stdout).
    #[arg(long, value_name = "PATH")]
    pub json_out: Option<PathBuf>,
}

impl ShipDiffArgs {
    /// Converts CLI arguments into a [`ShipDiffConfig`].
    #[must_use]
    pub fn to_config(&self) -> ShipDiffConfig {
        let mut cfg = ShipDiffConfig::new(self.spring.clone(), self.rust.clone());
        cfg.start = self.start;
        cfg.end = self.end;
        cfg.count = self.count;
        cfg.irreversible_only = self.irreversible_only;
        cfg.fetch_block = self.fetch_block;
        cfg.fetch_traces = self.fetch_traces;
        cfg.fetch_deltas = self.fetch_deltas;
        cfg.fetch_finality_data = self.fetch_finality_data;
        cfg.no_finality = self.no_finality;
        cfg.max_in_flight = self.max_in_flight;
        cfg.fail_fast = self.fail_fast;
        cfg.timeout = Duration::from_secs(self.timeout_secs);
        cfg.max_frame_bytes = self.max_frame_bytes;
        cfg.max_message_bytes = self.max_message_bytes;
        cfg.spill_dir.clone_from(&self.spill_dir);
        cfg.max_reported_divergences = self.max_reported_divergences;
        cfg
    }
}

/// CLI arguments for `antelope-node ship repack`.
#[derive(Debug, Args)]
pub struct ShipRepackArgs {
    /// Source SHiP directory (opened strictly read-only).
    #[arg(long, value_name = "DIR")]
    pub src: PathBuf,

    /// Destination SHiP directory (must not exist yet or must be empty).
    #[arg(long, value_name = "DIR")]
    pub dst: PathBuf,

    /// Target destination storage format (`native-v2`, `spring`, or `native-v1`).
    #[arg(long, value_enum)]
    pub to: RepackTargetFormatArg,

    /// Source storage format (`auto`, `native-v1`, `native-v2`, or `spring`; default: `auto`).
    #[arg(long, value_enum, default_value_t = RepackSourceFormatArg::Auto)]
    pub from: RepackSourceFormatArg,

    /// Optional inclusive start block number to slice from the source archive.
    #[arg(long, value_name = "N")]
    pub from_block: Option<u32>,

    /// Optional inclusive end block number to slice from the source archive.
    #[arg(long, value_name = "N")]
    pub to_block: Option<u32>,

    /// Segment rotation stride in blocks (`0` = single unrotated file; default: `1_000_000`).
    #[arg(long, value_name = "N", default_value_t = DEFAULT_STORAGE_STRIDE)]
    pub stride: u32,

    /// Optional cap on retained rotated destination segments (`None` = unlimited).
    #[arg(long, value_name = "N")]
    pub max_retained_files: Option<u32>,

    /// Optional cold archive directory for evicted rotated destination segments.
    #[arg(long, value_name = "DIR")]
    pub archive_dir: Option<PathBuf>,

    /// RFC 1950 zlib compression level (`0..=9`, default: `1`) for Spring SHiP output.
    #[arg(long, value_name = "0..9", default_value_t = DEFAULT_SHIP_ZLIB_LEVEL)]
    pub zlib_level: u32,

    /// Omit duplicate `raw_block` bytes from `native-v1`/`native-v2` SHiP output.
    #[arg(long, default_value_t = false)]
    pub no_raw_block: bool,

    /// Zstd compression level (`0..=19`, default: `3`) for `native-v2` output (`0` = uncompressed
    /// RFC 8878 frame, `1` = fastest, `3` = balanced default, `6..=9` = higher compression).
    #[arg(long, value_name = "0..19", default_value_t = DEFAULT_REPACK_ZSTD_LEVEL)]
    pub zstd_level: u8,

    /// Blocks grouped per columnar Zstd chunk (`1..=1024`, power of 2, default: `64`) for
    /// `native-v2` output. Larger values (e.g. `256` or `512`) improve compression ratio with
    /// slightly coarser random-access granularity.
    #[arg(long, value_name = "N", default_value_t = DEFAULT_FRAME_BLOCKS)]
    pub frame_blocks: u32,

    /// Post-repack check.
    ///
    /// Bare `--verify` (or `--verify=digest`) hashes the bytes read during conversion into
    /// stride-clipped windows and phase 2 reads only `--dst`. `--verify=full` re-reads `--src`
    /// and `--dst` independently. Digest checks the destination against what was read; full also
    /// re-checks the source. SHiP records are not self-verifying, so a bad source read is only
    /// caught by `--verify=full`.
    #[arg(
        long,
        value_enum,
        value_name = "MODE",
        num_args = 0..=1,
        default_missing_value = "digest",
        require_equals = true
    )]
    pub verify: Option<RepackVerifyArg>,

    /// Resume an interrupted repack whose `.antelope.repack.incomplete` v2 marker matches this
    /// source and configuration, truncating strictly to the last durable watermark and verifying
    /// the tail segment before appending.
    #[arg(long, default_value_t = false)]
    pub resume: bool,

    /// Worker threads for offline conversion and verification (`0` = auto; clamped to 64).
    /// Memory is bounded by a byte budget (512 MiB to 2 GiB for records) plus compressed chunks
    /// (roughly the same budget again, not multiplied by N). NativeV2 destinations always use
    /// the bulk write path and worker pipeline.
    #[arg(long, value_name = "N", default_value_t = 1)]
    pub jobs: u32,

    /// Emit machine-readable JSON summary on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Proactive disk free-space guard flags.
    #[command(flatten)]
    pub disk_guard: DiskGuardCliArgs,
}

/// CLI arguments for `antelope-node witness`.
#[derive(Debug, Args)]
pub struct WitnessArgs {
    /// Path to TOML witness configuration file (containing `[ha_mesh]` or flat HaMeshConfig keys).
    #[arg(long, value_name = "PATH")]
    pub config: PathBuf,

    /// Optional override for the encrypted `[ha_mesh]` TCP listen address.
    #[arg(long, value_name = "HOST:PORT")]
    pub listen: Option<String>,

    /// Optional read-only HTTP status bind address serving `GET /v1/ha/status` and `/health`.
    #[arg(long, value_name = "HOST:PORT")]
    pub http_status_listen: Option<String>,

    /// Operator log format (`compact`, `json`, or `spring`; default: `compact`).
    #[arg(long, value_name = "FORMAT")]
    pub log_format: Option<LogFormat>,

    /// Explicit `tracing` filter directive string (overrides `RUST_LOG`).
    #[arg(long, value_name = "DIRECTIVES")]
    pub log_filter: Option<String>,

    /// Optional path to a native rolling log file (teed alongside stderr without ANSI codes).
    #[arg(long, value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// Time-based rolling cadence for `--log-file` (`daily`, `hourly`, or `never`; default: `daily`).
    #[arg(long, value_name = "CADENCE")]
    pub log_rotation: Option<LogRotation>,

    /// Maximum active log file size in MiB before rolling (default: 100; 0 disables size rotation).
    #[arg(long, value_name = "MB")]
    pub log_max_size_mb: Option<u64>,

    /// Maximum rotated archive log files kept on disk (default: 14; 0 disables pruning).
    #[arg(long, value_name = "COUNT")]
    pub log_max_files: Option<usize>,
}

/// CLI arguments for `antelope-node ha`.
#[derive(Debug, Args)]
pub struct HaArgs {
    #[command(subcommand)]
    pub action: HaCommand,
}

/// Subcommands under `antelope-node ha`.
#[derive(Debug, Subcommand)]
pub enum HaCommand {
    /// Generate a fresh Ed25519 `[ha_mesh]` peer identity keypair (`chmod 600` on Unix).
    Keygen {
        /// Optional path to write the private key file (`ed25519-priv:...`).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },
    /// Query live `[ha_mesh]` quorum, epoch, lease, and peer status from a node or witness.
    Status {
        /// Running node or witness HTTP base URL (e.g. `http://127.0.0.1:58381`).
        #[arg(long, value_name = "URL", default_value = "http://127.0.0.1:18888")]
        endpoint: String,
        /// Emit raw JSON.
        #[arg(long, default_value_t = false)]
        json: bool,
    },
    /// Perform a zero-missed-blocks coordinated leadership handoff to a standby producer.
    Handoff {
        /// Current Active leader HTTP base URL.
        #[arg(long, value_name = "URL", default_value = "http://127.0.0.1:18888")]
        endpoint: String,
        /// Target standby producer `node_id` in `[ha_mesh.peers]`.
        #[arg(long, value_name = "NODE_ID")]
        target: String,
        /// Minimum quiet window (seconds before own next round) before stepping down.
        #[arg(long, value_name = "SECONDS", default_value_t = 10)]
        min_quiet_seconds: u64,
        /// Poll until this node cleanly steps down to Standby.
        #[arg(long, default_value_t = false)]
        wait: bool,
        /// Maximum seconds to wait when `--wait` is passed.
        #[arg(long, value_name = "SECONDS", default_value_t = 120)]
        timeout_secs: u64,
    },
    /// Generate a fresh `t-of-n` Threshold BLS12-381 keyset or split an existing `PVT_BLS_` finalizer key.
    ThresholdKeygen {
        /// Minimum cosigners required to sign a Savanna vote (e.g. `2`).
        #[arg(long, default_value_t = 2)]
        threshold: u16,
        /// Total key shares to generate (e.g. `3`).
        #[arg(long, default_value_t = 3)]
        shares: u16,
        /// Directory where `share-1.json .. share-N.json` (`chmod 600`) will be written.
        #[arg(long, value_name = "DIR")]
        out_dir: PathBuf,
        /// Optional path to a file containing an existing `PVT_BLS_...` (or `PUB_BLS_=KEY:PVT_BLS_...`)
        /// to split with zero on-chain finalizer key rotation.
        #[arg(long, value_name = "PATH")]
        split_existing_key_file: Option<PathBuf>,
    },
    /// Verify a Threshold BLS12-381 share JSON file's Feldman VSS commitments and Proof of Possession.
    ThresholdVerify {
        /// Path to `share-i.json`.
        #[arg(long, value_name = "PATH")]
        share: PathBuf,
    },
}

/// CLI arguments for `antelope-node drain`.
#[derive(Debug, Args)]
pub struct DrainArgs {
    /// Running node HTTP RPC base URL (e.g. `http://127.0.0.1:18888`).
    #[arg(long, value_name = "URL", default_value = "http://127.0.0.1:18888")]
    pub endpoint: String,

    /// Minimum quiet window (seconds before own next round) required to exit immediately.
    #[arg(long, value_name = "SECONDS", default_value_t = DEFAULT_DRAIN_MIN_QUIET_SECONDS)]
    pub min_quiet_seconds: u32,

    /// Cancel an armed graceful drain instead of triggering shutdown.
    #[arg(long, default_value_t = false)]
    pub cancel: bool,

    /// Query `/v1/producer/drain_status` without triggering or canceling a drain.
    #[arg(long, default_value_t = false)]
    pub status: bool,

    /// Wait until the target node finishes draining and closes its HTTP port.
    #[arg(long, default_value_t = false)]
    pub wait: bool,

    /// Maximum seconds to wait when `--wait` is passed (default `180`).
    #[arg(long, value_name = "SECONDS", default_value_t = 180)]
    pub timeout_secs: u64,

    /// Emit raw machine-readable JSON status output.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// Key type supported by `antelope-node keygen`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum KeygenKind {
    /// BLS12-381 Savanna finalizer keypair (`PUB_BLS_` / `PVT_BLS_`) + Proof of Possession (`SIG_BLS_`).
    Bls,
    /// secp256k1 (`K1`) block-signing or account keypair (`PUB_K1_` / `PVT_K1_`).
    K1,
    /// NIST P-256 (`R1`) block-signing or account keypair (`PUB_R1_` / `PVT_R1_`).
    R1,
    /// FIPS 204 `ML-DSA-87` post-quantum account, BP, or finalizer keypair (`PUB_MLDSA_` / `PVT_MLDSA_`) + PoP (`SIG_MLDSA_`).
    Mldsa,
    /// FIPS 204 `ML-DSA-65` (NIST Level 3) post-quantum account, BP, or finalizer keypair (`PUB_MLDSA65_` / `PVT_MLDSA65_`) + PoP (`SIG_MLDSA65_`).
    Mldsa65,
    /// Experimental Draft FIPS 206 `FN-DSA-512` (Falcon-512, devnet-only) keypair (`PUB_FNDSA512_` / `PVT_FNDSA512_`) + PoP (`SIG_FNDSA512_`).
    Fndsa512,
    /// Experimental Draft FIPS 206 `FN-DSA-1024` (Falcon-1024, devnet-only) keypair (`PUB_FNDSA1024_` / `PVT_FNDSA1024_`) + PoP (`SIG_FNDSA1024_`).
    Fndsa1024,
    /// RFC 8554 / SP 800-208 stateful hash-based `LMS` Savanna finalizer keypair (`PUB_LMS_` / `PVT_LMS_`) + PoP (`SIG_LMS_`).
    Lms,
}

/// CLI arguments for `antelope-node keygen`.
#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// Key algorithm to generate (`bls`, `k1`, `r1`, `mldsa`, `mldsa65`, `fndsa512`, `fndsa1024`, or `lms`).
    #[arg(long = "type", value_enum, default_value_t = KeygenKind::Bls)]
    pub kind: KeygenKind,

    /// LMS Merkle tree height (`5`, `10`, `15`, `20`, or `25`; default `15` for fast operator generation).
    #[arg(long, value_name = "HEIGHT", default_value_t = 15)]
    pub lms_height: u32,

    /// LMS LMOTS Winternitz parameter (`4` or `8`; default `4`).
    #[arg(long, value_name = "W", default_value_t = 4)]
    pub lms_winternitz: u32,

    /// Optional path to append `PUB=KEY:SECRET` directly (when set, private key is NEVER printed to stdout).
    #[arg(long, value_name = "PATH")]
    pub provider_out: Option<PathBuf>,

    /// Emit machine-readable JSON on stdout (private key omitted when `--provider-out` is set).
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// CLI arguments for `antelope-node init-genesis`.
#[derive(Debug, Args)]
pub struct InitGenesisArgs {
    /// Path to a chain specification TOML file (e.g. `specs/vaulta.toml`, `specs/alcor-testnet.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: PathBuf,

    /// Path to a Spring-compatible `genesis.json` (with optional `"savanna"` extension).
    #[arg(long, value_name = "PATH")]
    pub genesis_json: PathBuf,

    /// Destination path for the atomic Spring v8 Savanna genesis snapshot (`.bin` or `.bin.gz`).
    #[arg(long, value_name = "PATH")]
    pub out: PathBuf,

    /// Initial Savanna BLS12-381 finalizer public key (`PUB_BLS_...`, repeatable; sets or overrides `savanna.initial_finalizers`).
    #[arg(long = "finalizer-key", value_name = "PUB_BLS")]
    pub finalizer_keys: Vec<String>,

    /// Optional expected 64-character hex canonical chain ID (verified against `SpringGenesisState::compute_chain_id()`).
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Emit machine-readable JSON summary on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// CLI arguments for `antelope-node snapshot`.
#[derive(Debug, Args)]
pub struct SnapshotArgs {
    /// Detached ML-DSA-87 snapshot / artifact manifest action.
    #[command(subcommand)]
    pub command: SnapshotCommands,
}

/// Subcommands under `antelope-node snapshot`.
#[derive(Debug, Subcommand)]
pub enum SnapshotCommands {
    /// Sign a snapshot or release artifact into a detached FIPS 204 ML-DSA-87 manifest.
    Sign(SnapshotSignArgs),
    /// Verify a snapshot or release artifact against a detached ML-DSA-87 manifest (fails closed).
    Verify(SnapshotVerifyArgs),
}

/// CLI arguments for `antelope-node snapshot sign`.
#[derive(Debug, Args)]
pub struct SnapshotSignArgs {
    /// Path to the snapshot or release artifact file to sign.
    #[arg(long, value_name = "PATH")]
    pub file: PathBuf,

    /// Path to a signature provider file (`PUB_MLDSA_=KEY:PVT_MLDSA_`) or `PVT_MLDSA_` key file.
    #[arg(long, value_name = "PROVIDER_FILE")]
    pub key_file: PathBuf,

    /// Optional output path for the signed JSON manifest (defaults to `<file>.mldsa.json`).
    #[arg(long, value_name = "MANIFEST_PATH")]
    pub out: Option<PathBuf>,

    /// Optional 64-character hex chain ID to bind inside the signed manifest.
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Optional snapshot head block height to bind inside the signed manifest.
    #[arg(long, value_name = "N")]
    pub block_num: Option<u32>,

    /// Optional `PUB_MLDSA_...` selector when `--key-file` contains multiple ML-DSA-87 keys.
    #[arg(long, value_name = "PUB_MLDSA")]
    pub pubkey: Option<String>,

    /// Emit machine-readable JSON summary on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,

    /// Proactive disk free-space guard flags.
    #[command(flatten)]
    pub disk_guard: DiskGuardCliArgs,
}

/// CLI arguments for `antelope-node snapshot verify`.
#[derive(Debug, Args)]
pub struct SnapshotVerifyArgs {
    /// Path to the snapshot or release artifact file to verify.
    #[arg(long, value_name = "PATH")]
    pub file: PathBuf,

    /// Path to the detached ML-DSA-87 JSON manifest file.
    #[arg(long, value_name = "PATH")]
    pub manifest: PathBuf,

    /// Optional pinned `PUB_MLDSA_...` signer public key required to match the manifest.
    #[arg(long, value_name = "PUB_MLDSA")]
    pub pubkey: Option<String>,

    /// Emit machine-readable JSON verification report on stdout.
    #[arg(long, default_value_t = false)]
    pub json: bool,
}

/// CLI selector for finalized storage backend in `antelope-node replay`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReplayBackendArg {
    /// In-memory BTreeMap backend (`MemBackend`).
    Mem,
    /// Persistent pure-Rust `redb 5.0` backend (`RedbBackend`).
    Redb,
    /// Persistent `libmdbx 0.9` mmap B+tree backend (`MdbxBackend`).
    Mdbx,
}

impl From<ReplayBackendArg> for ReplayBackendKind {
    fn from(value: ReplayBackendArg) -> Self {
        match value {
            ReplayBackendArg::Mem => Self::Mem,
            ReplayBackendArg::Redb => Self::Redb,
            ReplayBackendArg::Mdbx => Self::Mdbx,
        }
    }
}

impl From<ReplayBackendArg> for ConfigBackend {
    fn from(value: ReplayBackendArg) -> Self {
        match value {
            ReplayBackendArg::Mem => Self::Mem,
            ReplayBackendArg::Redb => Self::Redb,
            ReplayBackendArg::Mdbx => Self::Mdbx,
        }
    }
}

/// CLI selector for WASM execution tier in `antelope-node` (`run`, `replay`, `shadow`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum ReplayEngineArg {
    /// Reference pure-Rust `wasmi 2.0.5` MVP interpreter (default).
    Wasmi,
    /// Wasmtime `51.0` Winch single-pass baseline compiler (Approach B in-module SoftFloat).
    Winch,
    /// Out-of-process Wasmtime `51.0` Cranelift optimizing compiler with automatic Winch fallback.
    Cranelift,
    /// Live Winch baseline with non-blocking background OOP Cranelift promotion & `.aclr` disk cache.
    Tiered,
    /// Dual-engine lockstep verification (`wasmi == Winch`, hard-fails on any divergence).
    Lockstep,
}

impl From<ReplayEngineArg> for ExecutionTier {
    fn from(value: ReplayEngineArg) -> Self {
        match value {
            ReplayEngineArg::Wasmi => Self::Wasmi,
            ReplayEngineArg::Winch => Self::Winch,
            ReplayEngineArg::Cranelift => Self::Cranelift,
            ReplayEngineArg::Tiered => Self::Tiered,
            ReplayEngineArg::Lockstep => Self::Lockstep,
        }
    }
}

impl From<ReplayEngineArg> for ConfigEngine {
    fn from(value: ReplayEngineArg) -> Self {
        match value {
            ReplayEngineArg::Wasmi => Self::Wasmi,
            ReplayEngineArg::Winch => Self::Winch,
            ReplayEngineArg::Cranelift => Self::Cranelift,
            ReplayEngineArg::Tiered => Self::Tiered,
            ReplayEngineArg::Lockstep => Self::Lockstep,
        }
    }
}

/// CLI arguments for `antelope-node replay`.
#[derive(Debug, Args)]
pub struct ReplayArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/telos.toml`, `specs/vaulta.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: PathBuf,

    /// Optional hex chain ID override (when reusing a timing-compatible chain spec on a public testnet).
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Spring v8 or Leap v6 snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or public `https://` URL.
    #[arg(long, value_name = "PATH_OR_URL")]
    pub snapshot: String,

    /// Optional expected SHA-256 hex digest pinning the `--snapshot` file or URL download.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Explicitly allow plain `http://` URLs and HTTPS->HTTP redirects for `--snapshot` (disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Finalized state store backend (`mem`, `redb`, or `mdbx`).
    #[arg(long, value_enum, default_value_t = ReplayBackendArg::Mem)]
    pub backend: ReplayBackendArg,

    /// Path to persistent `.redb` database file (required when `--backend redb`).
    #[arg(long, value_name = "PATH")]
    pub redb_path: Option<PathBuf>,

    /// Path to persistent `libmdbx` database directory (required when `--backend mdbx`).
    #[arg(long, value_name = "DIR")]
    pub mdbx_path: Option<PathBuf>,

    /// Explicit operator-mapped directory for temporary replay staging files (HTTP snapshot
    /// downloads, temporary `--compare-snapshot` exports, bulk-sort spill, and `--backend mem`
    /// reversible WAL). Never falls back to the OS temp directory.
    #[arg(long, alias = "snapshot-temp-dir", value_name = "DIR")]
    pub temp_dir: Option<PathBuf>,

    /// RAM budget in MiB for parallel sorting of snapshot sections during import (default: `2048` on 64-bit; `>= 16`).
    #[arg(long, value_name = "MB")]
    pub snapshot_sort_memory_mb: Option<u64>,

    /// WASM contract execution engine (`wasmi`, `winch`, `cranelift`, `tiered`, or `lockstep`).
    #[arg(long, value_enum, default_value_t = ReplayEngineArg::Wasmi)]
    pub engine: ReplayEngineArg,

    /// Public Antelope P2P peer endpoint (`HOST:PORT`) for live/sync block replay.
    #[arg(long, value_name = "HOST:PORT")]
    pub p2p_peer: Option<String>,

    /// Public Antelope HTTP/HTTPS API endpoint (`https://...`) for `get_raw_block` replay.
    #[arg(long, alias = "rpc-url", value_name = "URL")]
    pub rpc: Option<String>,

    /// Offline block-log file (`ABLG\x01` binary, raw length-prefixed, JSON array/golden object, or JSONL).
    #[arg(long, value_name = "PATH")]
    pub blocks_file: Option<PathBuf>,

    /// Optional maximum number of consecutive blocks to replay before stopping.
    #[arg(long, value_name = "N")]
    pub max_blocks: Option<u64>,

    /// Optional inclusive target end block height.
    #[arg(long, value_name = "HEIGHT")]
    pub end_block: Option<u32>,

    /// Optional output path to export the post-replay 25-section Spring v8 portable snapshot (`.bin` or `.bin.gz`).
    #[arg(long, value_name = "PATH")]
    pub export_snapshot: Option<PathBuf>,

    /// Optional expected Spring v8 snapshot path for strict Layer 5 25-section canonical comparison (exits non-zero on any diff).
    #[arg(long, value_name = "PATH")]
    pub compare_snapshot: Option<PathBuf>,

    /// Strictly compare non-consensus `code_object::first_block_used` metadata during `--compare-snapshot` (default: false).
    #[arg(long, default_value_t = false)]
    pub strict_code_meta: bool,

    /// Optional output path to write per-block Layer 4 SHiP deltas (NDJSON).
    #[arg(long, value_name = "PATH")]
    pub deltas_out: Option<PathBuf>,

    /// Optional output path to stream per-transaction contract-table read/write/scan access logs
    /// (NDJSON, refusing to overwrite existing files or collide with replay inputs/state dirs).
    /// Logs contract table accesses only (omits native account/permission/code/ABI/RAM/deferred/
    /// resource state; suitable for workload/parallelism analysis, not a complete conflict graph
    /// for parallel execution). Secondary-index accesses are logged under the secondary index's
    /// `table` name with the row's primary key (`pk`).
    #[arg(long, value_name = "PATH")]
    pub tx_access_log: Option<PathBuf>,

    /// Optional explicit output file path for Stage 1 `native-mldsa` shadow disagreement
    /// reproducer samples (JSONL, created only on disagreement; refuses paths inside
    /// `--mdbx-path`, `--temp-dir`, or staging scratch dirs, and collisions with replay
    /// input/output paths). An existing regular file at this path is kept and appended to
    /// (never truncated), unlike `--tx-access-log` which refuses existing files. When omitted,
    /// falls back to `<dir>/mldsa_shadow_disagreements.jsonl` under `--temp-dir`, `--mdbx-path`,
    /// or `--redb-path`'s parent if configured.
    #[arg(long, value_name = "FILE")]
    pub mldsa_shadow_capture: Option<PathBuf>,

    /// Optional expected Layer 4 SHiP delta fixture path (NDJSON or JSON array; exits non-zero on any diff).
    #[arg(long, value_name = "PATH")]
    pub verify_ship_deltas: Option<PathBuf>,

    /// Optional output path for the structured machine-readable JSON replay report.
    #[arg(long, value_name = "PATH")]
    pub json_report: Option<PathBuf>,

    /// Per-socket / HTTP request timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_IO_TIMEOUT_SECS)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,

    /// Enable WASM contract console output capture (`prints*`).
    #[arg(long, default_value_t = false)]
    pub contracts_console: bool,

    /// Proactive disk free-space guard flags.
    #[command(flatten)]
    pub disk_guard: DiskGuardCliArgs,
}

/// CLI arguments for `antelope-node run`.
///
/// Options can be supplied via `--config <PATH>` (TOML) and/or CLI flags. Explicit CLI flags
/// override scalar values in `--config`; repeatable lists (`--p2p-peer`, `--producer-name`,
/// `--signature-provider`) append after entries in `--config` with order-preserving deduplication.
#[derive(Args)]
pub struct RunNodeArgs {
    /// Optional TOML node configuration file (CLI flags override scalar values in this file).
    #[arg(short = 'c', long, value_name = "PATH")]
    pub config: Option<PathBuf>,

    /// Path to a public chain specification TOML file (e.g. `specs/alcor-testnet.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: Option<PathBuf>,

    /// Optional hex chain ID override.
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Spring v8 or Leap v6 snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or public `https://` URL.
    /// Optional when resuming an already-initialized persistent (`mdbx` / `redb`) `--data-dir`.
    #[arg(long, value_name = "PATH_OR_URL")]
    pub snapshot: Option<String>,

    /// Path to a Spring-compatible `genesis.json` (with optional `"savanna"` extension) to
    /// bootstrap an empty `--data-dir` directly into Savanna block `#1`. Mutually exclusive with
    /// `--snapshot` and `--reset-from-snapshot`.
    #[arg(long, value_name = "PATH")]
    pub genesis_json: Option<PathBuf>,

    /// Initial Savanna BLS12-381 finalizer public key (`PUB_BLS_...`, repeatable; used with
    /// `--genesis-json` when `genesis.json` omits `savanna.initial_finalizers` or to override them).
    #[arg(long = "finalizer-key", value_name = "PUB_BLS")]
    pub genesis_finalizer_keys: Vec<String>,

    /// Force wiping persisted state and re-importing `--snapshot` / `[chain].snapshot`.
    /// The SHiP history is kept through the snapshot head (its block id must match).
    #[arg(long, default_value_t = false)]
    pub reset_from_snapshot: bool,

    /// Delete the stored SHiP (state history) at startup, as Spring's `--delete-state-history`.
    /// The only full SHiP wipe; command line only.
    #[arg(long, default_value_t = false)]
    pub delete_state_history: bool,

    /// Optional expected SHA-256 hex digest pinning `--snapshot`.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Explicitly allow plain `http://` URLs for `--snapshot` (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub allow_insecure_http: Option<bool>,

    /// Finalized state store backend (`mem`, `redb`, or `mdbx`; default: `mdbx`).
    #[arg(long, value_enum)]
    pub backend: Option<ReplayBackendArg>,

    /// Root directory for node data (`blocks/`, `fork_db.dat`, default state & snapshots; default: `node-data`).
    #[arg(long, value_name = "DIR")]
    pub data_dir: Option<PathBuf>,

    /// Optional explicit path to `.redb` database file (defaults to `<data-dir>/state.redb`).
    #[arg(long, value_name = "PATH")]
    pub redb_path: Option<PathBuf>,

    /// Optional explicit path to `libmdbx` directory (defaults to `<data-dir>/state-mdbx`).
    #[arg(long, value_name = "DIR")]
    pub mdbx_path: Option<PathBuf>,

    /// RAM budget in MiB for parallel sorting of snapshot sections during import (default: `2048` on 64-bit; `>= 16`).
    #[arg(long, value_name = "MB")]
    pub snapshot_sort_memory_mb: Option<u64>,

    /// Optional explicit directory for on-disk block log storage (Spring `blocks-dir`; defaults to `<data-dir>/blocks`).
    #[arg(long, value_name = "DIR")]
    pub blocks_dir: Option<PathBuf>,

    /// Block log storage format (`auto`, `native-v1`, `native-v2`, `spring`, or `hybrid`; default: `auto`).
    #[arg(long, value_enum)]
    pub blocks_format: Option<StorageFormatArg>,

    /// Block log segment rotation stride in blocks (`0` = single unrotated file; default: `1_000_000`).
    #[arg(long, value_name = "N")]
    pub blocks_stride: Option<u32>,

    /// Optional cap on retained rotated block-log segments (`None` = unlimited).
    #[arg(long, value_name = "N")]
    pub blocks_max_retained_files: Option<u32>,

    /// Optional cold archive directory for evicted rotated block-log segments.
    #[arg(long, value_name = "DIR")]
    pub blocks_archive_dir: Option<PathBuf>,

    /// Read-only Spring archive directory or blocks.log for replay from plain genesis.
    #[arg(long, value_name = "PATH")]
    pub genesis_block_log: Option<PathBuf>,

    /// Existing Spring `blocks/` directory mounted strictly read-only (`--blocks-format hybrid`).
    #[arg(long, value_name = "DIR")]
    pub blocks_spring_dir: Option<PathBuf>,

    /// Optional Spring `retained_dir` override for read-only Spring block-log segments (`hybrid`).
    #[arg(long, value_name = "DIR")]
    pub blocks_spring_retained_dir: Option<PathBuf>,

    /// Optional explicit inclusive cutoff block for initial `hybrid` block-log mount.
    #[arg(long, value_name = "N")]
    pub blocks_hybrid_cutoff_block: Option<u32>,

    /// WASM contract execution engine (`wasmi`, `winch`, `cranelift`, `tiered`, or `lockstep`; default: `winch`).
    #[arg(long, value_enum)]
    pub engine: Option<ReplayEngineArg>,

    /// Optional local TCP address for inbound Antelope P2P server (e.g. `0.0.0.0:9876`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub p2p_listen: Option<SocketAddr>,

    /// Outbound Antelope P2P peers (`HOST:PORT`) to sync and follow (repeatable; appends to `[p2p].peers`).
    #[arg(long = "p2p-peer", value_name = "HOST:PORT")]
    pub p2p_peers: Vec<String>,

    /// Enable opt-in hybrid PQ TLS 1.3 (`X25519MLKEM768`) on P2P links (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub p2p_pq_tls: Option<bool>,

    /// Optional PEM certificate chain path for hybrid PQ P2P TLS listener.
    #[arg(long, value_name = "PATH")]
    pub p2p_tls_cert: Option<PathBuf>,

    /// Optional PEM private key path for hybrid PQ P2P TLS listener.
    #[arg(long, value_name = "PATH")]
    pub p2p_tls_key: Option<PathBuf>,

    /// Suppress outbound `packed_transaction` gossip for all P2P peers (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub p2p_suppress_tx_gossip: Option<bool>,

    /// Peer IPv4/IPv6 address or CIDR isolated from outbound `packed_transaction` gossip (repeatable).
    #[arg(long = "p2p-tx-isolated-peer", value_name = "IP_OR_CIDR")]
    pub p2p_tx_isolated_peers: Vec<String>,

    /// Optional local TCP address for off-thread HTTP/1.1 Chain API server (e.g. `127.0.0.1:8888`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub http_listen: Option<SocketAddr>,

    /// Optional local TCP address for pure-Rust RFC 6455 SHiP v1 WebSocket server (e.g. `127.0.0.1:8080`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub ship_listen: Option<SocketAddr>,

    /// Optional directory for persistent crash-safe indexed on-disk SHiP v1 history archive.
    #[arg(long, value_name = "DIR")]
    pub ship_dir: Option<PathBuf>,

    /// On-disk SHiP storage format (`auto`, `native-v1`, `native-v2`, `spring`, or `hybrid`; default: `auto`).
    #[arg(long, value_enum)]
    pub ship_format: Option<StorageFormatArg>,

    /// SHiP segment rotation stride in blocks (`0` = single unrotated file; default: `1_000_000`).
    #[arg(long, value_name = "N")]
    pub ship_stride: Option<u32>,

    /// Optional cap on retained rotated SHiP segments (`None` = unlimited).
    #[arg(long, value_name = "N")]
    pub ship_max_retained_files: Option<u32>,

    /// Optional cold archive directory for evicted rotated SHiP segments.
    #[arg(long, value_name = "DIR")]
    pub ship_archive_dir: Option<PathBuf>,

    /// RFC 1950 zlib compression level (`0..=9`, default: `1`) for Spring SHiP output.
    #[arg(long, value_name = "0..9")]
    pub ship_zlib_level: Option<u32>,

    /// Existing Spring `state-history/` directory mounted strictly read-only (`--ship-format hybrid`).
    #[arg(long, value_name = "DIR")]
    pub ship_spring_dir: Option<PathBuf>,

    /// Optional Spring `retained_dir` override for read-only Spring SHiP segments (`hybrid`).
    #[arg(long, value_name = "DIR")]
    pub ship_spring_retained_dir: Option<PathBuf>,

    /// Optional explicit inclusive cutoff block for initial `hybrid` SHiP mount.
    #[arg(long, value_name = "N")]
    pub ship_hybrid_cutoff_block: Option<u32>,

    /// Disable SHiP transaction/action trace history capture and serialization on the hot path.
    #[arg(long, default_value_t = false)]
    pub no_ship_trace_history: bool,

    /// Spring `trace-history-debug-mode`: write measured elapsed times, action console output,
    /// full exception text and uncapped error codes into SHiP traces.
    #[arg(long, default_value_t = false)]
    pub trace_history_debug_mode: bool,

    /// Disable SHiP chain state table delta capture and serialization on the hot path.
    #[arg(long, default_value_t = false)]
    pub no_ship_chain_state_history: bool,

    /// Initial full-state chain_state_history entry when the node starts on an empty chain
    /// state log: `full` (default, as Spring) or `none`.
    #[arg(long, value_name = "full|none")]
    pub ship_initial_state: Option<crate::config::ShipInitialStateMode>,

    /// Optional isolated local TCP address for read-only operator WebUI (`/`), SSE (`/api/stream`),
    /// JSON snapshot (`/api/snapshot`), and Prometheus `/metrics` (e.g. `127.0.0.1:9090`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub monitor_listen: Option<SocketAddr>,

    /// Optional local TCP address for the `ADEP` v1 Deep API binary server (e.g. `127.0.0.1:9091`).
    #[arg(long, value_name = "ADDR:PORT")]
    pub deep_api_listen: Option<SocketAddr>,

    /// Optional WormDB WormWire v1 TCP endpoint (`HOST:PORT`, e.g. `127.0.0.1:6389`) for async push.
    #[arg(long, value_name = "HOST:PORT")]
    pub wormdb_endpoint: Option<String>,

    /// Enable deterministic rolling SHA-256 finalized state commitments (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub state_commitment_hook: Option<bool>,

    /// Serve Savanna `finality_data` on SHiP v1 `get_blocks_request_v1` (default: true).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub finality_data_history: Option<bool>,

    /// Maximum recent blocks retained by SHiP (`unlimited`, `all`, `-1`, `0`, or `<N>`).
    #[arg(long, allow_hyphen_values = true, value_name = "unlimited|N")]
    pub ship_retain_blocks: Option<ShipRetainBlocks>,

    /// Minimum seconds between two background native-v1 SHiP retention compactions
    /// (default: 300; 0 = compact as soon as the retention slack is reached).
    #[arg(long, value_name = "SECS")]
    pub ship_compaction_min_interval_secs: Option<u64>,

    /// SHiP session read batches running at once across all clients (default: 0 =
    /// min(CPUs, 4)).
    #[arg(long, value_name = "N")]
    pub ship_max_concurrent_reads: Option<usize>,

    /// Most get_blocks_result frames one SHiP session read batch builds (default: 16).
    #[arg(long, value_name = "N")]
    pub ship_read_batch_max_blocks: Option<u32>,

    /// A SHiP session read batch stops once its frames reach this many bytes
    /// (default: 8388608).
    #[arg(long, value_name = "BYTES")]
    pub ship_read_batch_max_bytes: Option<usize>,

    /// Directory for periodic and on-demand atomic v8 snapshot exports.
    #[arg(long, value_name = "DIR")]
    pub snapshot_dir: Option<PathBuf>,

    /// Automatically export an atomic Spring v8 snapshot every N applied blocks.
    #[arg(long, value_name = "N")]
    pub snapshot_interval_blocks: Option<u64>,

    /// Explicitly enable `POST /v1/producer/create_snapshot` over HTTP (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub enable_admin_snapshot_api: Option<bool>,

    /// Per-socket I/O timeout in seconds (default: 30).
    #[arg(long, value_name = "SECS")]
    pub timeout_secs: Option<u64>,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, value_name = "BYTES")]
    pub max_frame_bytes: Option<usize>,

    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    #[arg(long, value_name = "N")]
    pub sync_batch_size: Option<u32>,

    /// Interval of the P2P `time_message` keepalive pings, in milliseconds (Spring
    /// `p2p-keepalive-interval-ms`; default: 10000). A peer that sends nothing for twice this
    /// long is disconnected.
    #[arg(long = "p2p-keepalive-interval-ms", value_name = "MS")]
    pub p2p_keepalive_interval_ms: Option<u64>,

    /// Inbound per-peer P2P message rate limit in messages per second (default: 500). Solicited
    /// sync blocks are exempt; every other message counts. Over the limit a peer stays connected:
    /// its transactions are dropped and its other messages are delayed. Raise on busy chains;
    /// `0` disables the limit for all inbound peers (use only on private or trusted peering
    /// links).
    #[arg(long = "p2p-max-messages-per-sec-per-peer", value_name = "N")]
    pub p2p_max_messages_per_sec_per_peer: Option<u32>,

    /// Threads verifying peer Savanna votes (Spring `vote-threads`; default: 4 on producers and
    /// finalizers, 0 on pure followers). `0` disables vote processing: peer votes are dropped on
    /// arrival and never relayed.
    #[arg(long = "vote-threads", value_name = "N")]
    pub vote_threads: Option<u16>,

    /// Enable WASM contract console output capture (`prints*`; default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub contracts_console: Option<bool>,

    /// Scheduled producer account name(s) authorized to produce blocks on this node (repeatable).
    #[arg(long = "producer-name", value_name = "ACCOUNT")]
    pub producer_names: Vec<String>,

    /// Spring-compatible `PUB=KEY:...` block or BLS12-381 finalizer signature provider (repeatable).
    /// Prefer `--signature-provider-file` in production so secrets do not appear in process lists.
    #[arg(long = "signature-provider", value_name = "PUB=KEY:SECRET")]
    pub signature_providers: Vec<String>,

    /// Line-oriented file containing `PUB=KEY:...` signature providers (`#` comments allowed).
    #[arg(long = "signature-provider-file", value_name = "PATH")]
    pub signature_provider_file: Option<PathBuf>,

    /// Explicit path to Savanna finalizer `safety.dat` (defaults to `<data_dir>/safety.dat`).
    #[arg(long = "safety-file", value_name = "PATH")]
    pub safety_file: Option<PathBuf>,

    /// Explicitly allow non-durable `FileSafetyStore` without parent-directory `fsync` on
    /// platforms lacking directory `fsync` (such as Windows dev/test runs; default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub allow_non_durable_safety_store: Option<bool>,

    /// Explicitly enable `/v1/producer/{pause,resume,paused,get_runtime_options,
    /// update_runtime_options,schedule_protocol_feature_activations,get_whitelist_blacklist,
    /// set_whitelist_blacklist,get_greylist,add_greylist_accounts,remove_greylist_accounts}`
    /// over HTTP (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub enable_producer_api: Option<bool>,

    /// Explicitly allow `/v1/producer/*` and `/v1/ha/*` when `--http-listen` binds a non-loopback
    /// address or when requests arrive from non-loopback peer sockets (default: false, fail-closed).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub allow_remote_producer_api: Option<bool>,

    /// Spring `actor-whitelist`: allow only these authorizing actors in speculative admission and
    /// local block production (repeatable; mutually exclusive with `--actor-blacklist`).
    #[arg(long = "actor-whitelist", value_name = "ACCOUNT")]
    pub actor_whitelist: Vec<String>,

    /// Spring `actor-blacklist`: reject these authorizing actors in speculative admission and
    /// local block production (repeatable; mutually exclusive with `--actor-whitelist`).
    #[arg(long = "actor-blacklist", value_name = "ACCOUNT")]
    pub actor_blacklist: Vec<String>,

    /// Spring `contract-whitelist`: allow only these contracts in speculative admission and
    /// local block production (repeatable; mutually exclusive with `--contract-blacklist`).
    #[arg(long = "contract-whitelist", value_name = "ACCOUNT")]
    pub contract_whitelist: Vec<String>,

    /// Spring `contract-blacklist`: reject these contracts in speculative admission and
    /// local block production (repeatable; mutually exclusive with `--contract-whitelist`).
    #[arg(long = "contract-blacklist", value_name = "ACCOUNT")]
    pub contract_blacklist: Vec<String>,

    /// Spring `action-blacklist`: reject `"CONTRACT::ACTION"` pairs in speculative admission and
    /// local block production (repeatable).
    #[arg(long = "action-blacklist", value_name = "CONTRACT::ACTION")]
    pub action_blacklist: Vec<String>,

    /// Spring `key-blacklist`: reject transactions signed by these public keys in speculative
    /// admission and local block production (repeatable; `EOS...`, `PUB_K1_...`, `PUB_R1_...`,
    /// `PUB_WA_...`, fork/PQ keys).
    #[arg(long = "key-blacklist", value_name = "PUBLIC_KEY")]
    pub key_blacklist: Vec<String>,

    /// Spring `resource-greylist`: accounts subject to `greylist-limit` throttling during
    /// speculative admission and local block production (repeatable).
    #[arg(long = "resource-greylist", value_name = "ACCOUNT")]
    pub resource_greylist: Vec<String>,

    /// Spring `greylist-limit` (`1..=1000`, default `1000`): elastic resource multiplier ceiling
    /// for accounts in `resource-greylist`.
    #[arg(long = "greylist-limit", value_name = "N")]
    pub greylist_limit: Option<u32>,

    /// Spring `disable-subjective-billing`: master kill switch disabling subjective CPU billing
    /// across all lanes (default: false).
    #[arg(long = "disable-subjective-billing", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub disable_subjective_billing: Option<bool>,

    /// Spring `disable-subjective-api-billing`: skip subjective failure billing for HTTP API
    /// pushed transactions (default: true).
    #[arg(long = "disable-subjective-api-billing", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub disable_subjective_api_billing: Option<bool>,

    /// Spring `disable-subjective-p2p-billing`: skip subjective failure billing for P2P gossiped
    /// transactions (default: true).
    #[arg(long = "disable-subjective-p2p-billing", num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub disable_subjective_p2p_billing: Option<bool>,

    /// Spring `disable-subjective-account-billing`: exempt accounts from subjective CPU deduction,
    /// failure charging, and failure-count throttling (repeatable).
    #[arg(long = "disable-subjective-account-billing", value_name = "ACCOUNT")]
    pub disable_subjective_account_billing: Vec<String>,

    /// Spring `subjective-cpu-leeway-us` (`>= 0`, default `31000`): subjective CPU leeway in
    /// microseconds allowed for speculative and produced transaction execution deadlines.
    #[arg(long = "subjective-cpu-leeway-us", value_name = "US")]
    pub subjective_cpu_leeway_us: Option<i32>,

    /// Spring `subjective-account-max-failures` (default `3`, `0` disables): verified failure
    /// threshold per account within the failure window before throttling.
    #[arg(long = "subjective-account-max-failures", value_name = "N")]
    pub subjective_account_max_failures: Option<u32>,

    /// Spring `subjective-account-max-failures-window-size` (default `1`, `>= 1`): window size in
    /// blocks for counting per-account verified failures.
    #[arg(
        long = "subjective-account-max-failures-window-size",
        value_name = "BLOCKS"
    )]
    pub subjective_account_max_failures_window_size: Option<u32>,

    /// Spring `subjective-account-decay-time-minutes` (default `1440`, `>= 1`): decay horizon in
    /// minutes for per-account subjective CPU bills.
    #[arg(long = "subjective-account-decay-time-minutes", value_name = "MINUTES")]
    pub subjective_account_decay_time_minutes: Option<u32>,

    /// Start block production paused until resumed via `/v1/producer/resume` (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub start_paused: Option<bool>,

    /// Allow block production even when head is stale or trailing peers (default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub enable_stale_production: Option<bool>,

    /// Keep accepted signed pending transaction writes strictly inside an active local production
    /// window so dependent pending transactions enter the pool even in default `read_mode = "head"`
    /// (default: false).
    #[arg(
        long = "producer-speculative-pending-writes",
        num_args = 0..=1,
        default_missing_value = "true",
        require_equals = true
    )]
    pub producer_speculative_pending_writes: Option<bool>,

    /// Maximum pending transactions retained in the mempool.
    #[arg(long, value_name = "N")]
    pub max_mempool_trxs: Option<usize>,

    /// Spring `produce-block-offset-ms`: release the last block of a round this many
    /// milliseconds before its timestamp; must be below one round (default: 450).
    #[arg(long, value_name = "MS")]
    pub produce_block_offset_ms: Option<u32>,

    /// Spring `production-pause-vote-timeout-ms`: pause block production when no vote from the
    /// relevant finalizers arrived within this many milliseconds; 0 disables (default: 6000).
    #[arg(long, value_name = "MS")]
    pub production_pause_vote_timeout_ms: Option<u32>,

    /// Deprecated: no effect on block production timing (use --produce-block-offset-ms).
    #[arg(long, value_name = "PCT")]
    pub cpu_effort_percent: Option<u32>,

    /// Deprecated: no effect on block production timing (use --produce-block-offset-ms).
    #[arg(long, allow_hyphen_values = true, value_name = "US")]
    pub produce_time_offset_us: Option<i32>,

    /// Deprecated: no effect on block production timing (use --produce-block-offset-ms).
    #[arg(long, allow_hyphen_values = true, value_name = "US")]
    pub last_block_time_offset_us: Option<i32>,

    /// Serve `POST /v1/chain/get_accounts_by_authorizers` (Spring `enable-account-queries`;
    /// default: false).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub enable_account_queries: Option<bool>,

    /// Speculative transaction time limit in milliseconds (Spring `max-transaction-time`;
    /// default: 30; negative = unlimited; 0 is rejected).
    #[arg(
        long = "max-transaction-time",
        allow_hyphen_values = true,
        value_name = "MS"
    )]
    pub max_transaction_time_ms: Option<i32>,

    /// Per-call ABI (de)serialization deadline in milliseconds for the HTTP and Deep APIs
    /// (Spring `abi-serializer-max-time-ms`; default: 15; must be >= 1).
    #[arg(long, value_name = "MS")]
    pub abi_serializer_max_time_ms: Option<u64>,

    /// Spring `read-only-threads` (0 disables `send_read_only_transaction`; default: 3 on a
    /// non-producer node with `--http-listen`, 0 otherwise; not allowed on a producer).
    #[arg(long, value_name = "N")]
    pub read_only_threads: Option<u32>,

    /// Spring `read-only-write-window-time-us` (default: 200000).
    #[arg(long, value_name = "US")]
    pub read_only_write_window_time_us: Option<u32>,

    /// Spring `read-only-read-window-time-us` (default: 60000; must be > 10000).
    #[arg(long, value_name = "US")]
    pub read_only_read_window_time_us: Option<u32>,

    /// Row-walk time limit of `get_table_rows` / `get_producers` in milliseconds (Spring
    /// `http-max-response-time-ms`; default: 15; -1 = unlimited). On the chain writer it also
    /// limits `get_currency_balance` / `get_currency_stats` scans, never below 15 ms.
    #[arg(long, allow_hyphen_values = true, value_name = "MS")]
    pub http_max_response_time_ms: Option<i64>,

    /// Rows `get_currency_balance` and `get_currency_stats` may scan in one request (default:
    /// 100000; must be >= 1).
    #[arg(long, value_name = "ROWS")]
    pub http_max_scanned_rows: Option<u64>,

    /// Where HTTP chain reads come from and whether accepted pending transaction writes stay
    /// applied: `head` (default, head state on the chain writer; rolls back speculative writes),
    /// `speculative` (strictly opt-in Spring `read-mode = speculative`: keeps accepted pending
    /// writes applied for dependent transactions and serves HTTP reads from the pending block), or
    /// `irreversible` (finalized state off the chain writer, as Spring's
    /// `read-mode = irreversible` reports it; needs the mdbx or redb backend).
    #[arg(long, value_name = "MODE")]
    pub http_read_mode: Option<crate::read_view::HttpReadMode>,

    /// Recent canonical blocks retained in the in-memory Savanna light-client bootstrap &
    /// action-proof cache (default: 18000; valid range 0..=100000; 0 disables the cache).
    #[arg(long, value_name = "BLOCKS")]
    pub light_proof_cache_blocks: Option<usize>,

    /// Maximum in-memory storage budget in GiB for `POST /v1/chain/send_transaction2`
    /// (`retry_trx = true`; Spring `transaction-retry-max-storage-size-gb`; default: 0 = off).
    /// Not allowed on producer nodes or with `--http-read-mode irreversible`.
    #[arg(long, value_name = "GB")]
    pub transaction_retry_max_storage_size_gb: Option<u64>,

    /// Minimum interval in seconds between P2P re-broadcasts of unseen retry transactions
    /// (Spring `transaction-retry-interval-sec`; default: 20; must be >= 20).
    #[arg(long, value_name = "SEC")]
    pub transaction_retry_interval_sec: Option<u32>,

    /// Maximum transaction expiration horizon in seconds accepted by `retry_trx = true`
    /// (Spring `transaction-retry-max-expiration-sec`; default: 120; must be > retry interval
    /// when retry is enabled).
    #[arg(long, value_name = "SEC")]
    pub transaction_retry_max_expiration_sec: Option<u32>,

    /// Finality-stall timeout in seconds for already-included retry transactions awaiting LIB or
    /// `retry_trx_num_blocks` confirmation (default: 300; must be >= 30 when retry is enabled;
    /// returns HTTP 408 `deadline_exception`, never `3040005 expired_tx_exception`).
    #[arg(long, value_name = "SEC")]
    pub transaction_retry_included_stall_timeout_sec: Option<u32>,

    /// Maximum concurrently held HTTP retry waiters / tracked retry transactions (default: 1024;
    /// must be >= 1 when retry is enabled).
    #[arg(long, value_name = "N")]
    pub transaction_retry_max_waiters: Option<usize>,

    /// Maximum concurrently held HTTP retry waiters per canonical socket client IP address
    /// (default: 0 = disabled / bounded by `--transaction-retry-max-waiters`; leave 0 behind a
    /// reverse proxy and set a positive value only when clients connect directly).
    #[arg(long, value_name = "N")]
    pub transaction_retry_max_waiters_per_ip: Option<usize>,

    /// Opt-in off-writer Linux/glibc `malloc_trim(0)` maintenance task after 60s post-burst quiet
    /// dwell (default: false; off by default on producers).
    #[arg(long, num_args = 0..=1, default_missing_value = "true", require_equals = true)]
    pub allocator_trim_enabled: Option<bool>,

    /// Operator log format (`compact`, `json`, or `spring`; default: `compact`).
    #[arg(long, value_name = "FORMAT")]
    pub log_format: Option<LogFormat>,

    /// Explicit `tracing` filter directive string (overrides `RUST_LOG` and `[node].log_filter`).
    #[arg(long, value_name = "DIRECTIVES")]
    pub log_filter: Option<String>,

    /// Optional path to a native rolling log file (teed alongside stderr without ANSI codes).
    #[arg(long, value_name = "PATH")]
    pub log_file: Option<PathBuf>,

    /// Time-based rolling cadence for `--log-file` (`daily`, `hourly`, or `never`; default: `daily`).
    #[arg(long, value_name = "CADENCE")]
    pub log_rotation: Option<LogRotation>,

    /// Maximum active log file size in MiB before rolling (default: 100; 0 disables size rotation).
    #[arg(long, value_name = "MB")]
    pub log_max_size_mb: Option<u64>,

    /// Maximum rotated archive log files kept on disk (default: 14; 0 disables pruning).
    #[arg(long, value_name = "COUNT")]
    pub log_max_files: Option<usize>,

    /// Periodic live-status log interval in seconds (default: 5; 0 disables periodic heartbeats
    /// while preserving state transitions and lifecycle logs).
    #[arg(long, value_name = "SECS")]
    pub status_interval_secs: Option<u64>,

    /// Locally produced block log verbosity (`round` or `block`; defaults to `block` in `spring`
    /// format and `round` otherwise).
    #[arg(long, value_name = "MODE")]
    pub log_produced_blocks: Option<ProducedBlockLogMode>,

    /// Filesystem `fsync` durability cadence (`strict`, `checkpoint`, `periodic`, or `none`;
    /// default: `strict`). Never relaxes Savanna `safety.dat` (`SB-04`).
    #[arg(long, value_name = "MODE")]
    pub durability: Option<crate::durability::DurabilityCadence>,

    /// Finalized-block interval between durable `fsync` barriers when `--durability periodic`
    /// (default: 1000 when neither interval is set; 0 disables block trigger).
    #[arg(long, value_name = "N")]
    pub sync_interval_blocks: Option<u32>,

    /// Elapsed-time interval in milliseconds between durable `fsync` barriers when
    /// `--durability periodic` (default: 5000 when neither interval is set; 0 disables time trigger).
    #[arg(long, value_name = "MS")]
    pub sync_interval_ms: Option<u64>,

    /// Optional per-store durability override for the block log (`strict`, `checkpoint`,
    /// `periodic`, or `none`; inherits `--durability` / `[node].durability` when omitted).
    #[arg(long, value_name = "MODE")]
    pub blocks_durability: Option<crate::durability::DurabilityCadence>,

    /// Optional per-store durability override for SHiP disk storage (`strict`, `checkpoint`,
    /// `periodic`, or `none`; inherits `--durability` / `[node].durability` when omitted).
    #[arg(long, value_name = "MODE")]
    pub ship_durability: Option<crate::durability::DurabilityCadence>,

    /// Hard RAM budget in MiB for the scan-resistant S3-FIFO L1 hot-row cache over finalized
    /// read-only state (`0` = disabled; Phase 1 is read-tier only and refused on producers/finalizers).
    #[arg(long, value_name = "MB")]
    pub hot_row_cache_mb: Option<u64>,

    /// Maximum `key.len() + value.len()` in bytes eligible for L1 hot-row caching (default: 65536).
    #[arg(long, value_name = "BYTES")]
    pub hot_row_cache_max_entry_bytes: Option<usize>,

    /// Maximum percentage (`0..=50`, default: 15) of L1 hot-row cache data budget reserved for
    /// Ghost-gated negative (`Absent`) entries (`0` disables negative caching).
    #[arg(long, value_name = "PCT")]
    pub hot_row_cache_negative_pct: Option<u8>,

    /// Maximum filesystem usage percentage before proactive clean shutdown (`0.0..<100.0`,
    /// default: 98.0; 0 disables percentage check).
    #[arg(long, value_name = "PCT")]
    pub max_disk_usage_pct: Option<f64>,

    /// Minimum free filesystem space floor in GiB before proactive clean shutdown (`>= 0.0`,
    /// default: 4.0; 0 disables).
    #[arg(long, value_name = "GB")]
    pub min_free_disk_gb: Option<f64>,

    /// Background polling interval in seconds for the proactive disk free-space guard (`1..=3600`,
    /// default: 10).
    #[arg(long, value_name = "SECS")]
    pub disk_check_interval_secs: Option<u64>,
}

impl RunNodeArgs {
    #[cfg(test)]
    fn resolve(self) -> Result<(Option<PathBuf>, ResolvedRunOptions)> {
        let config_path = self.config.clone();
        let file_cfg = match &config_path {
            Some(path) => Some(NodeConfigFile::from_toml_file(path)?),
            None => None,
        };
        self.resolve_with_loaded_config(
            config_path,
            file_cfg,
            &ProfileRegistry::builtin_spring_only(),
        )
    }

    fn resolve_with_loaded_config(
        self,
        config_path: Option<PathBuf>,
        file_cfg: Option<NodeConfigFile>,
        registry: &ProfileRegistry<'_>,
    ) -> Result<(Option<PathBuf>, ResolvedRunOptions)> {
        let overrides = RunCliOverrides {
            spec: self.spec,
            chain_id: self.chain_id,
            snapshot: self.snapshot,
            genesis_json: self.genesis_json,
            genesis_finalizer_keys: self.genesis_finalizer_keys,
            reset_from_snapshot: self.reset_from_snapshot,
            delete_state_history: self.delete_state_history,
            snapshot_sha256: self.snapshot_sha256,
            allow_insecure_http: self.allow_insecure_http,
            backend: self.backend.map(Into::into),
            data_dir: self.data_dir,
            redb_path: self.redb_path,
            mdbx_path: self.mdbx_path,
            snapshot_sort_memory_mb: self.snapshot_sort_memory_mb,
            blocks_dir: self.blocks_dir,
            blocks_format: self.blocks_format.map(Into::into),
            blocks_stride: self.blocks_stride,
            blocks_max_retained_files: self.blocks_max_retained_files,
            blocks_archive_dir: self.blocks_archive_dir,
            blocks_spring_dir: self.blocks_spring_dir,
            genesis_block_log: self.genesis_block_log,
            blocks_spring_retained_dir: self.blocks_spring_retained_dir,
            blocks_hybrid_cutoff_block: self.blocks_hybrid_cutoff_block,
            engine: self.engine.map(Into::into),
            p2p_listen: self.p2p_listen,
            p2p_peers: self.p2p_peers,
            p2p_pq_tls: self.p2p_pq_tls,
            p2p_tls_cert: self.p2p_tls_cert,
            p2p_tls_key: self.p2p_tls_key,
            p2p_suppress_tx_gossip: self.p2p_suppress_tx_gossip,
            p2p_tx_isolated_peers: self.p2p_tx_isolated_peers,
            http_listen: self.http_listen,
            ship_listen: self.ship_listen,
            ship_dir: self.ship_dir,
            ship_format: self.ship_format.map(Into::into),
            ship_stride: self.ship_stride,
            ship_max_retained_files: self.ship_max_retained_files,
            ship_archive_dir: self.ship_archive_dir,
            ship_zlib_level: self.ship_zlib_level,
            ship_trace_history: self.no_ship_trace_history.then_some(false),
            ship_trace_history_debug_mode: self.trace_history_debug_mode.then_some(true),
            ship_chain_state_history: self.no_ship_chain_state_history.then_some(false),
            ship_initial_state: self.ship_initial_state,
            ship_spring_dir: self.ship_spring_dir,
            ship_spring_retained_dir: self.ship_spring_retained_dir,
            ship_hybrid_cutoff_block: self.ship_hybrid_cutoff_block,
            monitor_listen: self.monitor_listen,
            deep_api_listen: self.deep_api_listen,
            wormdb_endpoint: self.wormdb_endpoint,
            state_commitment_hook: self.state_commitment_hook,
            finality_data_history: self.finality_data_history,
            ship_retain_blocks: self.ship_retain_blocks,
            ship_compaction_min_interval_secs: self.ship_compaction_min_interval_secs,
            ship_max_concurrent_reads: self.ship_max_concurrent_reads,
            ship_read_batch_max_blocks: self.ship_read_batch_max_blocks,
            ship_read_batch_max_bytes: self.ship_read_batch_max_bytes,
            snapshot_dir: self.snapshot_dir,
            snapshot_interval_blocks: self.snapshot_interval_blocks,
            enable_admin_snapshot_api: self.enable_admin_snapshot_api,
            timeout_secs: self.timeout_secs,
            max_frame_bytes: self.max_frame_bytes,
            sync_batch_size: self.sync_batch_size,
            p2p_keepalive_interval_ms: self.p2p_keepalive_interval_ms,
            p2p_max_messages_per_sec_per_peer: self.p2p_max_messages_per_sec_per_peer,
            vote_threads: self.vote_threads,
            contracts_console: self.contracts_console,
            producer_names: self.producer_names,
            signature_providers: self.signature_providers,
            signature_provider_file: self.signature_provider_file,
            safety_file: self.safety_file,
            allow_non_durable_safety_store: self.allow_non_durable_safety_store,
            enable_producer_api: self.enable_producer_api,
            allow_remote_producer_api: self.allow_remote_producer_api,
            producer_api_token: std::env::var(crate::config::PRODUCER_API_TOKEN_ENV).ok(),
            start_paused: self.start_paused,
            enable_stale_production: self.enable_stale_production,
            producer_speculative_pending_writes: self.producer_speculative_pending_writes,
            max_mempool_trxs: self.max_mempool_trxs,
            produce_block_offset_ms: self.produce_block_offset_ms,
            production_pause_vote_timeout_ms: self.production_pause_vote_timeout_ms,
            cpu_effort_percent: self.cpu_effort_percent,
            produce_time_offset_us: self.produce_time_offset_us,
            last_block_time_offset_us: self.last_block_time_offset_us,
            enable_account_queries: self.enable_account_queries,
            max_transaction_time_ms: self.max_transaction_time_ms,
            actor_whitelist: self.actor_whitelist,
            actor_blacklist: self.actor_blacklist,
            contract_whitelist: self.contract_whitelist,
            contract_blacklist: self.contract_blacklist,
            action_blacklist: self.action_blacklist,
            key_blacklist: self.key_blacklist,
            resource_greylist: self.resource_greylist,
            greylist_limit: self.greylist_limit,
            disable_subjective_billing: self.disable_subjective_billing,
            disable_subjective_api_billing: self.disable_subjective_api_billing,
            disable_subjective_p2p_billing: self.disable_subjective_p2p_billing,
            disable_subjective_account_billing: self.disable_subjective_account_billing,
            subjective_cpu_leeway_us: self.subjective_cpu_leeway_us,
            subjective_account_max_failures: self.subjective_account_max_failures,
            subjective_account_max_failures_window_size: self
                .subjective_account_max_failures_window_size,
            subjective_account_decay_time_minutes: self.subjective_account_decay_time_minutes,
            abi_serializer_max_time_ms: self.abi_serializer_max_time_ms,
            read_only_threads: self.read_only_threads,
            read_only_write_window_time_us: self.read_only_write_window_time_us,
            read_only_read_window_time_us: self.read_only_read_window_time_us,
            http_max_response_time_ms: self.http_max_response_time_ms,
            http_max_scanned_rows: self.http_max_scanned_rows,
            http_read_mode: self.http_read_mode,
            light_proof_cache_blocks: self.light_proof_cache_blocks,
            transaction_retry_max_storage_size_gb: self.transaction_retry_max_storage_size_gb,
            transaction_retry_interval_sec: self.transaction_retry_interval_sec,
            transaction_retry_max_expiration_sec: self.transaction_retry_max_expiration_sec,
            transaction_retry_included_stall_timeout_sec: self
                .transaction_retry_included_stall_timeout_sec,
            transaction_retry_max_waiters: self.transaction_retry_max_waiters,
            transaction_retry_max_waiters_per_ip: self.transaction_retry_max_waiters_per_ip,
            allocator_trim_enabled: self.allocator_trim_enabled,
            log_format: self.log_format,
            log_filter: self.log_filter,
            log_file: self.log_file,
            log_rotation: self.log_rotation,
            log_max_size_mb: self.log_max_size_mb,
            log_max_files: self.log_max_files,
            status_interval_secs: self.status_interval_secs,
            log_produced_blocks: self.log_produced_blocks,
            durability: self.durability,
            sync_interval_blocks: self.sync_interval_blocks,
            sync_interval_ms: self.sync_interval_ms,
            blocks_durability: self.blocks_durability,
            ship_durability: self.ship_durability,
            hot_row_cache_mb: self.hot_row_cache_mb,
            hot_row_cache_max_entry_bytes: self.hot_row_cache_max_entry_bytes,
            hot_row_cache_negative_pct: self.hot_row_cache_negative_pct,
            max_disk_usage_pct: self.max_disk_usage_pct,
            min_free_disk_gb: self.min_free_disk_gb,
            disk_check_interval_secs: self.disk_check_interval_secs,
        };
        let resolved = resolve_run_options_with_registry(file_cfg, overrides, registry)?;
        Ok((config_path, resolved))
    }
}

impl std::fmt::Debug for RunNodeArgs {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RunNodeArgs")
            .field("config", &self.config)
            .field("spec", &self.spec)
            .field("chain_id", &self.chain_id)
            .field("snapshot", &self.snapshot)
            .field("genesis_json", &self.genesis_json)
            .field("genesis_finalizer_keys", &self.genesis_finalizer_keys)
            .field("backend", &self.backend)
            .field("data_dir", &self.data_dir)
            .field("blocks_dir", &self.blocks_dir)
            .field("blocks_format", &self.blocks_format)
            .field("blocks_stride", &self.blocks_stride)
            .field("blocks_max_retained_files", &self.blocks_max_retained_files)
            .field("blocks_archive_dir", &self.blocks_archive_dir)
            .field("blocks_spring_dir", &self.blocks_spring_dir)
            .field("genesis_block_log", &self.genesis_block_log)
            .field(
                "blocks_spring_retained_dir",
                &self.blocks_spring_retained_dir,
            )
            .field(
                "blocks_hybrid_cutoff_block",
                &self.blocks_hybrid_cutoff_block,
            )
            .field("engine", &self.engine)
            .field("p2p_listen", &self.p2p_listen)
            .field("p2p_peers", &self.p2p_peers)
            .field("p2p_pq_tls", &self.p2p_pq_tls)
            .field("p2p_tls_cert", &self.p2p_tls_cert)
            .field("p2p_tls_key", &self.p2p_tls_key)
            .field("p2p_suppress_tx_gossip", &self.p2p_suppress_tx_gossip)
            .field("p2p_tx_isolated_peers", &self.p2p_tx_isolated_peers)
            .field("http_listen", &self.http_listen)
            .field("ship_listen", &self.ship_listen)
            .field("ship_dir", &self.ship_dir)
            .field("ship_format", &self.ship_format)
            .field("ship_stride", &self.ship_stride)
            .field("ship_max_retained_files", &self.ship_max_retained_files)
            .field("ship_archive_dir", &self.ship_archive_dir)
            .field("ship_zlib_level", &self.ship_zlib_level)
            .field("ship_spring_dir", &self.ship_spring_dir)
            .field("ship_spring_retained_dir", &self.ship_spring_retained_dir)
            .field("ship_hybrid_cutoff_block", &self.ship_hybrid_cutoff_block)
            .field("no_ship_trace_history", &self.no_ship_trace_history)
            .field("trace_history_debug_mode", &self.trace_history_debug_mode)
            .field(
                "no_ship_chain_state_history",
                &self.no_ship_chain_state_history,
            )
            .field("ship_initial_state", &self.ship_initial_state)
            .field("monitor_listen", &self.monitor_listen)
            .field("deep_api_listen", &self.deep_api_listen)
            .field("wormdb_endpoint", &self.wormdb_endpoint)
            .field("state_commitment_hook", &self.state_commitment_hook)
            .field("producer_names", &self.producer_names)
            .field(
                "signature_providers",
                &format!("[REDACTED; {} entries]", self.signature_providers.len()),
            )
            .field("signature_provider_file", &self.signature_provider_file)
            .field("safety_file", &self.safety_file)
            .field("enable_producer_api", &self.enable_producer_api)
            .field("allow_remote_producer_api", &self.allow_remote_producer_api)
            .field("actor_whitelist", &self.actor_whitelist)
            .field("actor_blacklist", &self.actor_blacklist)
            .field("contract_whitelist", &self.contract_whitelist)
            .field("contract_blacklist", &self.contract_blacklist)
            .field("action_blacklist", &self.action_blacklist)
            .field("key_blacklist", &self.key_blacklist)
            .field("resource_greylist", &self.resource_greylist)
            .field("greylist_limit", &self.greylist_limit)
            .field(
                "disable_subjective_billing",
                &self.disable_subjective_billing,
            )
            .field(
                "disable_subjective_api_billing",
                &self.disable_subjective_api_billing,
            )
            .field(
                "disable_subjective_p2p_billing",
                &self.disable_subjective_p2p_billing,
            )
            .field(
                "disable_subjective_account_billing",
                &self.disable_subjective_account_billing,
            )
            .field("subjective_cpu_leeway_us", &self.subjective_cpu_leeway_us)
            .field(
                "subjective_account_max_failures",
                &self.subjective_account_max_failures,
            )
            .field(
                "subjective_account_max_failures_window_size",
                &self.subjective_account_max_failures_window_size,
            )
            .field(
                "subjective_account_decay_time_minutes",
                &self.subjective_account_decay_time_minutes,
            )
            .field("start_paused", &self.start_paused)
            .field("enable_stale_production", &self.enable_stale_production)
            .field(
                "producer_speculative_pending_writes",
                &self.producer_speculative_pending_writes,
            )
            .field("max_mempool_trxs", &self.max_mempool_trxs)
            .field("produce_block_offset_ms", &self.produce_block_offset_ms)
            .field(
                "production_pause_vote_timeout_ms",
                &self.production_pause_vote_timeout_ms,
            )
            .field("cpu_effort_percent", &self.cpu_effort_percent)
            .field("produce_time_offset_us", &self.produce_time_offset_us)
            .field("last_block_time_offset_us", &self.last_block_time_offset_us)
            .field("enable_account_queries", &self.enable_account_queries)
            .field("max_transaction_time_ms", &self.max_transaction_time_ms)
            .field(
                "abi_serializer_max_time_ms",
                &self.abi_serializer_max_time_ms,
            )
            .field("read_only_threads", &self.read_only_threads)
            .field(
                "read_only_write_window_time_us",
                &self.read_only_write_window_time_us,
            )
            .field(
                "read_only_read_window_time_us",
                &self.read_only_read_window_time_us,
            )
            .field("http_max_response_time_ms", &self.http_max_response_time_ms)
            .field("http_max_scanned_rows", &self.http_max_scanned_rows)
            .field("http_read_mode", &self.http_read_mode)
            .field("light_proof_cache_blocks", &self.light_proof_cache_blocks)
            .field(
                "transaction_retry_max_storage_size_gb",
                &self.transaction_retry_max_storage_size_gb,
            )
            .field(
                "transaction_retry_interval_sec",
                &self.transaction_retry_interval_sec,
            )
            .field(
                "transaction_retry_max_expiration_sec",
                &self.transaction_retry_max_expiration_sec,
            )
            .field(
                "transaction_retry_included_stall_timeout_sec",
                &self.transaction_retry_included_stall_timeout_sec,
            )
            .field(
                "transaction_retry_max_waiters",
                &self.transaction_retry_max_waiters,
            )
            .field(
                "transaction_retry_max_waiters_per_ip",
                &self.transaction_retry_max_waiters_per_ip,
            )
            .field("allocator_trim_enabled", &self.allocator_trim_enabled)
            .field("log_format", &self.log_format)
            .field("log_filter", &self.log_filter)
            .field("log_file", &self.log_file)
            .field("log_rotation", &self.log_rotation)
            .field("log_max_size_mb", &self.log_max_size_mb)
            .field("log_max_files", &self.log_max_files)
            .field("status_interval_secs", &self.status_interval_secs)
            .field("log_produced_blocks", &self.log_produced_blocks)
            .field("hot_row_cache_mb", &self.hot_row_cache_mb)
            .field(
                "hot_row_cache_max_entry_bytes",
                &self.hot_row_cache_max_entry_bytes,
            )
            .field(
                "hot_row_cache_negative_pct",
                &self.hot_row_cache_negative_pct,
            )
            .field("max_disk_usage_pct", &self.max_disk_usage_pct)
            .field("min_free_disk_gb", &self.min_free_disk_gb)
            .field("disk_check_interval_secs", &self.disk_check_interval_secs)
            .finish()
    }
}

/// CLI arguments for `antelope-node shadow`.
#[derive(Debug, Args)]
pub struct ShadowArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/telos-testnet.toml`).
    #[arg(long, alias = "chain-spec", value_name = "PATH")]
    pub spec: PathBuf,

    /// Optional hex chain ID override.
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Spring v8 portable snapshot local path (`.bin`, `.bin.gz`, `.bin.zst`) or public `https://` URL.
    #[arg(long, value_name = "PATH_OR_URL")]
    pub snapshot: String,

    /// Optional expected SHA-256 hex digest pinning `--snapshot`.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Explicitly allow plain `http://` URLs for `--snapshot`.
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Finalized state store backend (`mem`, `redb`, or `mdbx`).
    #[arg(long, value_enum, default_value_t = ReplayBackendArg::Mem)]
    pub backend: ReplayBackendArg,

    /// Path to persistent `.redb` database file (required when `--backend redb`).
    #[arg(long, value_name = "PATH")]
    pub redb_path: Option<PathBuf>,

    /// Path to persistent `libmdbx` database directory (required when `--backend mdbx`).
    #[arg(long, value_name = "DIR")]
    pub mdbx_path: Option<PathBuf>,

    /// Explicit operator-mapped directory for temporary shadow staging files (HTTP snapshot
    /// downloads, bulk-sort spill, and `--backend mem` reversible WAL). Never falls back to OS `/tmp`.
    #[arg(
        long,
        alias = "snapshot-temp-dir",
        alias = "data-dir",
        value_name = "DIR"
    )]
    pub temp_dir: Option<PathBuf>,

    /// WASM contract execution engine (`wasmi`, `winch`, `cranelift`, `tiered`, or `lockstep`).
    #[arg(long, value_enum, default_value_t = ReplayEngineArg::Wasmi)]
    pub engine: ReplayEngineArg,

    /// Public Antelope P2P peer endpoint (`HOST:PORT`) streaming live/catch-up blocks.
    #[arg(long, value_name = "HOST:PORT")]
    pub p2p_peer: String,

    /// Reference public `nodeos` HTTP/HTTPS API endpoint (`https://...`) for live cross-checking.
    #[arg(long, value_name = "URL")]
    pub reference_rpc: String,

    /// Optional maximum number of consecutive blocks to validate before exiting.
    #[arg(long, value_name = "N")]
    pub max_blocks: Option<u64>,

    /// Optional inclusive target end block height.
    #[arg(long, value_name = "HEIGHT")]
    pub end_block: Option<u32>,

    /// Cross-check cadence against `--reference-rpc` in blocks (always checks final block).
    #[arg(long, default_value_t = 50, value_name = "N")]
    pub check_every: u64,

    /// Accounts cross-checked via `/v1/chain/get_account` and `/v1/chain/get_currency_balance` (repeatable).
    #[arg(long = "check-account", value_name = "ACCOUNT")]
    pub check_accounts: Vec<String>,

    /// Token contract account for `get_currency_balance` checks.
    #[arg(long, default_value = "eosio.token", value_name = "ACCOUNT")]
    pub currency_code: String,

    /// Optional symbol filter for `get_currency_balance` (e.g. `TLOS`).
    #[arg(long, value_name = "SYMBOL")]
    pub currency_symbol: Option<String>,

    /// Tables cross-checked via `get_table_rows` (`json: false`), formatted `CODE:SCOPE:TABLE[:LIMIT]` (repeatable).
    #[arg(long = "check-table", value_name = "CODE:SCOPE:TABLE[:LIMIT]")]
    pub check_tables: Vec<String>,

    /// Skip live-head account/balance/table checks while catching up behind `--reference-rpc` (block checks still run strictly).
    #[arg(long, default_value_t = false)]
    pub allow_lagged_state_skip: bool,

    /// Optional output path to atomically export a post-shadow 25-section Spring v8 snapshot.
    #[arg(long, value_name = "PATH")]
    pub export_snapshot: Option<PathBuf>,

    /// Optional output path for the structured machine-readable JSON shadow report.
    #[arg(long, value_name = "PATH")]
    pub json_report: Option<PathBuf>,

    /// Optional explicit output file path for Stage 1 `native-mldsa` shadow disagreement
    /// reproducer samples (JSONL, created only on disagreement; refuses paths inside
    /// `--mdbx-path`, `--temp-dir`, or staging scratch dirs, and collisions with shadow
    /// input/output paths). An existing regular file at this path is kept and appended to
    /// (never truncated), unlike `--tx-access-log` which refuses existing files. When omitted,
    /// falls back to `<dir>/mldsa_shadow_disagreements.jsonl` under `--temp-dir`, `--mdbx-path`,
    /// or `--redb-path`'s parent if configured.
    #[arg(long, value_name = "FILE")]
    pub mldsa_shadow_capture: Option<PathBuf>,

    /// Per-socket / HTTP request timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_IO_TIMEOUT_SECS)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per P2P `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,

    /// Enable WASM contract console output capture (`prints*`).
    #[arg(long, default_value_t = false)]
    pub contracts_console: bool,
}

/// CLI arguments for `antelope-node light-client`.
#[derive(Debug, Args)]
pub struct LightClientArgs {
    /// Path to a public chain specification TOML file (e.g. `specs/vaulta.toml`).
    #[arg(long, value_name = "PATH")]
    pub chain_spec: PathBuf,

    /// Optional hex chain ID override (useful when reusing a timing-compatible chain spec on a public testnet).
    #[arg(long, value_name = "HEX")]
    pub chain_id: Option<String>,

    /// Path to a local Spring v8 portable snapshot (`.bin`, `.bin.gz`, or `.bin.zst`) for bootstrap.
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Optional public HTTPS URL of a Spring v8 portable snapshot (streams only the leading 512 KiB bootstrap prefix unless `--snapshot-sha256` is pinned).
    #[arg(long, value_name = "URL")]
    pub snapshot_url: Option<String>,

    /// Explicitly allow plain `http://` URLs for `--snapshot-url` (insecure; disabled by default).
    #[arg(long, default_value_t = false)]
    pub allow_insecure_http: bool,

    /// Optional expected SHA-256 hex digest pinning the `--snapshot` file or `--snapshot-url` download.
    #[arg(long, value_name = "HEX")]
    pub snapshot_sha256: Option<String>,

    /// Public Antelope P2P peer endpoint (`HOST:PORT`, e.g. `peer.example.org:9876`).
    #[arg(long, value_name = "HOST:PORT")]
    pub peer: Option<String>,

    /// Auxiliary public Antelope HTTP/HTTPS API endpoint (`https://...`) for catch-up/verification.
    #[arg(long, value_name = "URL")]
    pub rpc_url: Option<String>,

    /// Optional maximum number of consecutive blocks to sync and verify before exiting.
    #[arg(long, value_name = "N")]
    pub max_blocks: Option<u64>,

    /// Optional path to durable `safety.dat` state (`SB-04` atomic-fsync store).
    #[arg(long, value_name = "PATH")]
    pub safety_file: Option<PathBuf>,

    /// Optional path to write a machine-readable JSON verification report.
    #[arg(long, value_name = "PATH")]
    pub json_report: Option<PathBuf>,

    /// Per-socket operation timeout in seconds.
    #[arg(long, default_value_t = DEFAULT_IO_TIMEOUT_SECS)]
    pub timeout_secs: u64,

    /// Maximum accepted incoming P2P frame size in bytes (`SB-06`).
    #[arg(long, default_value_t = DEFAULT_MAX_FRAME_BYTES)]
    pub max_frame_bytes: usize,

    /// Maximum consecutive blocks requested per `sync_request_message` batch.
    #[arg(long, default_value_t = DEFAULT_SYNC_BATCH_SIZE)]
    pub sync_batch_size: u32,
}

/// Command-line options for `antelope-node`.
#[derive(Debug, Parser)]
#[command(
    name = "antelope-node",
    version,
    about = "Antelope in Rust — independent second node implementation"
)]
pub struct Cli {
    /// Optional subcommand (`light-client`).
    #[command(subcommand)]
    pub command: Option<Commands>,

    /// Path to a public chain specification TOML file (e.g. `specs/vaulta.toml`).
    #[arg(long, value_name = "PATH")]
    pub chain_spec: Option<PathBuf>,

    /// Optional path to a Spring v8 portable snapshot for snapshot-forward bootstrap.
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Directory for local node state, WAL, and durable `safety.dat` storage.
    #[arg(long, value_name = "PATH", env = "ANTELOPE_DATA_DIR")]
    pub data_dir: Option<PathBuf>,

    /// Node operating mode.
    #[arg(long, value_enum, default_value_t = NodeMode::Validate)]
    pub mode: NodeMode,

    /// Validate the chain specification and print resolved consensus parameters, then exit.
    #[arg(long, default_value_t = false)]
    pub validate_only: bool,
}

#[cfg(any(feature = "fast-mldsa", feature = "native-mldsa"))]
fn log_mldsa_verifier_startup_banner() {
    static LOGGED: std::sync::Once = std::sync::Once::new();
    LOGGED.call_once(|| {
        let status = antelope_crypto::mldsa_verifier_status();
        let decider_mode = if status.fast_mldsa_compiled {
            "experimental opt-in"
        } else {
            "default"
        };
        if status.native_compiled {
            let shadow_state = if status.native_shadow_active {
                if status.native_avx2_available {
                    "active (avx2)"
                } else {
                    "active (portable-c)"
                }
            } else {
                "inactive (unsupported target or worker unavailable)"
            };
            tracing::info!(
                target: "node",
                decider = status.decider,
                fast_mldsa_compiled = status.fast_mldsa_compiled,
                native_mldsa_compiled = status.native_compiled,
                native_mldsa_shadow = shadow_state,
                "ML-DSA verifier: decider={} ({}), native-mldsa shadow={}",
                status.decider,
                decider_mode,
                shadow_state,
            );
        } else {
            tracing::info!(
                target: "node",
                decider = status.decider,
                fast_mldsa_compiled = status.fast_mldsa_compiled,
                "ML-DSA verifier: decider={} ({})",
                status.decider,
                decider_mode,
            );
        }
    });
}

#[cfg(not(any(feature = "fast-mldsa", feature = "native-mldsa")))]
fn log_mldsa_verifier_startup_banner() {}

impl ReplayArgs {
    /// Validates `--mldsa-shadow-capture <FILE>` (when explicitly provided) against replay
    /// input/output path collisions and state/staging directories without touching disk.
    fn validate_mldsa_shadow_capture(&self) -> Result<()> {
        let Some(path) = self.mldsa_shadow_capture.as_deref() else {
            return Ok(());
        };
        let mut peer_paths: Vec<(&'static str, &std::path::Path)> =
            vec![("--spec", self.spec.as_path())];
        if !replay::is_http_url(&self.snapshot) {
            peer_paths.push(("--snapshot", std::path::Path::new(&self.snapshot)));
        }
        if let Some(p) = self.blocks_file.as_deref() {
            peer_paths.push(("--blocks-file", p));
        }
        if let Some(p) = self.compare_snapshot.as_deref() {
            peer_paths.push(("--compare-snapshot", p));
        }
        if let Some(p) = self.verify_ship_deltas.as_deref() {
            peer_paths.push(("--verify-ship-deltas", p));
        }
        if let Some(p) = self.deltas_out.as_deref() {
            peer_paths.push(("--deltas-out", p));
        }
        if let Some(p) = self.tx_access_log.as_deref() {
            peer_paths.push(("--tx-access-log", p));
        }
        if let Some(p) = self.export_snapshot.as_deref() {
            peer_paths.push(("--export-snapshot", p));
        }
        if let Some(p) = self.json_report.as_deref() {
            peer_paths.push(("--json-report", p));
        }
        if let Some(p) = self.redb_path.as_deref() {
            peer_paths.push(("--redb-path", p));
        }

        let mut forbidden_dirs: Vec<(&'static str, &std::path::Path)> = Vec::new();
        if let Some(d) = self.mdbx_path.as_deref() {
            forbidden_dirs.push(("--mdbx-path", d));
        }
        if let Some(d) = self.temp_dir.as_deref() {
            forbidden_dirs.push(("--temp-dir", d));
        }

        let mut scratch_dirs: Vec<PathBuf> = Vec::new();
        if let Some(redb) = self.redb_path.as_deref() {
            let redb_parent = replay::parent_dir_or_dot(redb);
            scratch_dirs.push(redb_parent.join(replay::SNAPSHOT_SORT_TMP_DIR_NAME));
            scratch_dirs.push(redb_parent.join(replay::REPLAY_TMP_DIR_NAME));
        }
        if let Some(compare) = self.compare_snapshot.as_deref() {
            scratch_dirs.push(replay::parent_dir_or_dot(compare).join(replay::REPLAY_TMP_DIR_NAME));
        }

        replay::validate_mldsa_shadow_capture_path(
            path,
            &replay::MldsaShadowCaptureValidationContext {
                peer_paths: &peer_paths,
                forbidden_dirs: &forbidden_dirs,
                scratch_dirs: &scratch_dirs,
            },
        )
    }
}

impl ShadowArgs {
    /// Validates `--mldsa-shadow-capture <FILE>` (when explicitly provided) against shadow
    /// input/output path collisions and state/staging directories without touching disk.
    fn validate_mldsa_shadow_capture(&self) -> Result<()> {
        let Some(path) = self.mldsa_shadow_capture.as_deref() else {
            return Ok(());
        };
        let mut peer_paths: Vec<(&'static str, &std::path::Path)> =
            vec![("--spec", self.spec.as_path())];
        if !replay::is_http_url(&self.snapshot) {
            peer_paths.push(("--snapshot", std::path::Path::new(&self.snapshot)));
        }
        if let Some(p) = self.export_snapshot.as_deref() {
            peer_paths.push(("--export-snapshot", p));
        }
        if let Some(p) = self.json_report.as_deref() {
            peer_paths.push(("--json-report", p));
        }
        if let Some(p) = self.redb_path.as_deref() {
            peer_paths.push(("--redb-path", p));
        }

        let mut forbidden_dirs: Vec<(&'static str, &std::path::Path)> = Vec::new();
        if let Some(d) = self.mdbx_path.as_deref() {
            forbidden_dirs.push(("--mdbx-path", d));
        }
        if let Some(d) = self.temp_dir.as_deref() {
            forbidden_dirs.push(("--temp-dir", d));
        }

        let mut scratch_dirs: Vec<PathBuf> = Vec::new();
        if let Some(redb) = self.redb_path.as_deref() {
            let redb_parent = replay::parent_dir_or_dot(redb);
            scratch_dirs.push(redb_parent.join(replay::SNAPSHOT_SORT_TMP_DIR_NAME));
            scratch_dirs.push(redb_parent.join(shadow::SHADOW_DOWNLOAD_DIR_NAME));
        }

        replay::validate_mldsa_shadow_capture_path(
            path,
            &replay::MldsaShadowCaptureValidationContext {
                peer_paths: &peer_paths,
                forbidden_dirs: &forbidden_dirs,
                scratch_dirs: &scratch_dirs,
            },
        )
    }
}

#[cfg(any(feature = "native-mldsa", test))]
fn resolve_mldsa_shadow_disagreement_path(
    explicit_file: Option<&std::path::Path>,
    temp_dir: Option<&std::path::Path>,
    mdbx_path: Option<&std::path::Path>,
    redb_path: Option<&std::path::Path>,
) -> Option<PathBuf> {
    if let Some(file) = explicit_file {
        return Some(file.to_path_buf());
    }
    let dir = temp_dir.or(mdbx_path).or_else(|| {
        redb_path
            .and_then(|p| p.parent())
            .filter(|p| !p.as_os_str().is_empty())
    });
    dir.map(|d| d.join("mldsa_shadow_disagreements.jsonl"))
}

#[cfg(feature = "native-mldsa")]
fn configure_mldsa_shadow_disagreement_file(data_dir: &std::path::Path) {
    antelope_crypto::set_mldsa_shadow_disagreement_file(
        data_dir.join("mldsa_shadow_disagreements.jsonl"),
    );
}

#[cfg(not(feature = "native-mldsa"))]
fn configure_mldsa_shadow_disagreement_file(_data_dir: &std::path::Path) {}

#[cfg(feature = "native-mldsa")]
fn configure_mldsa_shadow_disagreement_opt(
    explicit_file: Option<&std::path::Path>,
    temp_dir: Option<&std::path::Path>,
    mdbx_path: Option<&std::path::Path>,
    redb_path: Option<&std::path::Path>,
) {
    if let Some(path) =
        resolve_mldsa_shadow_disagreement_path(explicit_file, temp_dir, mdbx_path, redb_path)
    {
        antelope_crypto::set_mldsa_shadow_disagreement_file(path);
    }
}

#[cfg(not(feature = "native-mldsa"))]
fn configure_mldsa_shadow_disagreement_opt(
    explicit_file: Option<&std::path::Path>,
    _temp_dir: Option<&std::path::Path>,
    _mdbx_path: Option<&std::path::Path>,
    _redb_path: Option<&std::path::Path>,
) {
    if let Some(path) = explicit_file {
        tracing::warn!(
            target: "node",
            path = %path.display(),
            "--mldsa-shadow-capture was specified, but this binary was built without the `native-mldsa` feature; no shadow capture file will be written"
        );
    }
}

#[cfg(feature = "native-mldsa")]
fn log_mldsa_shadow_shutdown_summary() {
    let status = antelope_crypto::mldsa_verifier_status();
    if status.native_shadow_active {
        antelope_crypto::mldsa::mldsa_native_shadow_flush();
    }
    antelope_crypto::flush_mldsa_shadow_disagreements_to_disk();
    let checked = antelope_crypto::mldsa_native_shadow_checked();
    let disagreements = antelope_crypto::mldsa_native_shadow_disagreements();
    let dropped = antelope_crypto::mldsa_native_shadow_dropped();
    let disconnected = antelope_crypto::mldsa_native_shadow_disconnected();
    if !status.native_shadow_active
        && checked == 0
        && disagreements == 0
        && dropped == 0
        && disconnected == 0
    {
        return;
    }
    tracing::info!(
        target: "node",
        decider = status.decider,
        worker_active = status.native_shadow_active,
        checked,
        disagreements,
        dropped,
        disconnected,
        "ML-DSA native shadow shutdown summary: worker_active={} checked={checked} disagreements={disagreements} dropped={dropped} disconnected={disconnected}",
        status.native_shadow_active,
    );
}

#[cfg(not(feature = "native-mldsa"))]
fn log_mldsa_shadow_shutdown_summary() {}

async fn run_light_client(args: LightClientArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    let (spec, resolved_profile) = registry.load_and_resolve_spec(&args.chain_spec)?;
    registry.log_startup_banner(resolved_profile);
    log_mldsa_verifier_startup_banner();
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };

    let cfg = LightClientConfig {
        spec,
        chain_id,
        snapshot_path: args.snapshot,
        snapshot_url: args.snapshot_url,
        peer: args.peer,
        rpc_url: args.rpc_url,
        max_blocks: args.max_blocks,
        safety_file: args.safety_file,
        json_report: args.json_report,
        timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
    };
    let opts = LightClientRunOptions {
        allow_insecure_http: args.allow_insecure_http,
        snapshot_sha256,
        allow_chain_id_override,
        max_rpc_response_bytes: None,
    };

    let _report = light_client::run_with_options(cfg, opts).await?;
    Ok(())
}

fn run_scaffold(cli: Cli, registry: &ProfileRegistry<'_>) -> Result<()> {
    let chain_spec = cli
        .chain_spec
        .ok_or_else(|| anyhow::anyhow!("--chain-spec <PATH> is required"))?;
    let data_dir = cli.data_dir.unwrap_or_else(|| PathBuf::from("node-data"));

    let (spec, resolved_profile) = registry.load_and_resolve_spec(&chain_spec)?;
    registry.log_startup_banner(resolved_profile);

    let bft_reference = QuorumThresholds::standard_bft(21)
        .context("failed to compute reference 21-finalizer BFT quorum thresholds")?;

    tracing::info!(
        network = %spec.network.name,
        chain_id = %spec.network.chain_id,
        block_interval_ms = spec.timing.block_interval_ms,
        blocks_per_round = spec.timing.blocks_per_round,
        data_dir = %data_dir.display(),
        mode = ?cli.mode,
        "loaded antelope-node configuration"
    );

    println!(
        "antelope-node: network={} chain_id={} interval={}ms round={} snapshot_format=v{} builtin_features={} ref_quorum=(W={},T={},halt={},equiv={},fin={})",
        spec.network.name,
        spec.network.chain_id,
        spec.timing.block_interval_ms,
        spec.timing.blocks_per_round,
        SnapshotVersion::V8.as_u32(),
        ProtocolFeature::ALL.len(),
        bft_reference.total_weight,
        bft_reference.threshold,
        bft_reference.halt_weight,
        bft_reference.equivocation_weight,
        bft_reference.invalid_finalization_weight,
    );

    if let Some(snapshot_path) = &cli.snapshot {
        println!(
            "antelope-node: snapshot bootstrap path configured: {}",
            snapshot_path.display()
        );
    }

    if cli.validate_only {
        return Ok(());
    }

    println!(
        "antelope-node: scaffold ready (mode={:?}, data_dir={}); use `antelope-node light-client` for Phase 1 P2P verification",
        cli.mode,
        data_dir.display()
    );
    Ok(())
}

async fn run_replay_cmd(args: ReplayArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    args.validate_mldsa_shadow_capture()?;
    let (spec, resolved_profile) = registry.load_and_resolve_spec(&args.spec)?;
    let feature_registry = registry.build_feature_registry(resolved_profile, &spec)?;
    let snapshot_registry = registry.snapshot_registry(resolved_profile)?;
    registry.log_startup_banner(resolved_profile);
    configure_mldsa_shadow_disagreement_opt(
        args.mldsa_shadow_capture.as_deref(),
        args.temp_dir.as_deref(),
        args.mdbx_path.as_deref(),
        args.redb_path.as_deref(),
    );
    log_mldsa_verifier_startup_banner();
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };

    let mut sources: Vec<ReplaySource> = Vec::new();
    if let Some(path) = args.blocks_file {
        sources.push(ReplaySource::BlocksFile(path));
    }
    if let Some(peer) = args.p2p_peer {
        sources.push(ReplaySource::P2pPeer(peer));
    }
    if let Some(rpc) = args.rpc {
        sources.push(ReplaySource::Rpc(rpc));
    }
    if sources.len() > 1 {
        bail!("specify at most one block source (--blocks-file, --p2p-peer, or --rpc)");
    }

    let disk_guard = args.disk_guard.resolve_disk_guard_config()?;

    let cfg = ReplayConfig {
        spec,
        chain_id,
        allow_chain_id_override,
        snapshot: args.snapshot,
        snapshot_sha256,
        allow_insecure_http: args.allow_insecure_http,
        backend: args.backend.into(),
        redb_path: args.redb_path,
        mdbx_path: args.mdbx_path,
        temp_dir: args.temp_dir,
        snapshot_sort_memory_mb: args.snapshot_sort_memory_mb,
        engine: args.engine.into(),
        source: sources.into_iter().next(),
        max_blocks: args.max_blocks,
        end_block: args.end_block,
        export_snapshot: args.export_snapshot,
        compare_snapshot: args.compare_snapshot,
        strict_code_meta: args.strict_code_meta,
        deltas_out: args.deltas_out,
        tx_access_log: args.tx_access_log,
        verify_ship_deltas: args.verify_ship_deltas,
        json_report: args.json_report,
        timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
        max_rpc_response_bytes: None,
        contracts_console: args.contracts_console,
        disk_guard,
    };

    let _report = replay::run_replay_with_profile_features_and_snapshot_registry(
        cfg,
        resolved_profile,
        feature_registry,
        snapshot_registry,
    )
    .await?;
    log_mldsa_shadow_shutdown_summary();
    Ok(())
}

fn parse_shadow_table_spec(raw: &str) -> Result<ShadowTableCheck> {
    let parts: Vec<&str> = raw.split(':').collect();
    if parts.len() != 3 && parts.len() != 4 {
        bail!("invalid --check-table '{raw}': expected CODE:SCOPE:TABLE or CODE:SCOPE:TABLE:LIMIT");
    }
    let limit = if parts.len() == 4 {
        parts[3]
            .parse::<u32>()
            .with_context(|| format!("invalid limit in --check-table '{raw}'"))?
    } else {
        10
    };
    Ok(ShadowTableCheck {
        code: parts[0].to_owned(),
        scope: parts[1].to_owned(),
        table: parts[2].to_owned(),
        limit,
    })
}

async fn run_shadow_cmd(args: ShadowArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    args.validate_mldsa_shadow_capture()?;
    let (spec, resolved_profile) = registry.load_and_resolve_spec(&args.spec)?;
    let feature_registry = registry.build_feature_registry(resolved_profile, &spec)?;
    let snapshot_registry = registry.snapshot_registry(resolved_profile)?;
    registry.log_startup_banner(resolved_profile);
    configure_mldsa_shadow_disagreement_opt(
        args.mldsa_shadow_capture.as_deref(),
        args.temp_dir.as_deref(),
        args.mdbx_path.as_deref(),
        args.redb_path.as_deref(),
    );
    log_mldsa_verifier_startup_banner();
    let allow_chain_id_override = args.chain_id.is_some();
    let chain_id = match &args.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &args.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };
    let check_accounts = if args.check_accounts.is_empty() {
        vec!["eosio.token".to_owned()]
    } else {
        args.check_accounts
    };
    let mut check_tables = Vec::with_capacity(args.check_tables.len());
    for raw in &args.check_tables {
        check_tables.push(parse_shadow_table_spec(raw)?);
    }
    if check_tables.is_empty() {
        check_tables.push(ShadowTableCheck {
            code: "eosio.token".to_owned(),
            scope: "eosio.token".to_owned(),
            table: "accounts".to_owned(),
            limit: 10,
        });
    }

    let cfg = ShadowConfig {
        spec,
        chain_id,
        allow_chain_id_override,
        snapshot: args.snapshot,
        snapshot_sha256,
        allow_insecure_http: args.allow_insecure_http,
        backend: args.backend.into(),
        redb_path: args.redb_path,
        mdbx_path: args.mdbx_path,
        temp_dir: args.temp_dir,
        engine: args.engine.into(),
        p2p_peer: args.p2p_peer,
        reference_rpc: args.reference_rpc,
        max_blocks: args.max_blocks,
        end_block: args.end_block,
        check_every_n_blocks: args.check_every.max(1),
        check_accounts,
        check_currency_code: args.currency_code,
        check_currency_symbol: args.currency_symbol,
        check_tables,
        require_tip_state_match: !args.allow_lagged_state_skip,
        export_snapshot: args.export_snapshot,
        json_report: args.json_report,
        timeout: Duration::from_secs(args.timeout_secs),
        max_frame_bytes: args.max_frame_bytes,
        sync_batch_size: args.sync_batch_size,
        max_rpc_response_bytes: None,
        contracts_console: args.contracts_console,
    };

    let _report = shadow::run_shadow_with_profile_features_and_snapshot_registry(
        cfg,
        resolved_profile,
        feature_registry,
        snapshot_registry,
    )
    .await?;
    log_mldsa_shadow_shutdown_summary();
    Ok(())
}

async fn run_full_node_cmd(args: RunNodeArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    // Load optional config TOML strictly read-only, then resolve and validate the chain spec
    // through `registry` BEFORE touching genesis files, opening log files, creating `data_dir`,
    // opening any store, or binding any socket (Constraints #6, #11, #16).
    let config_path = args.config.clone();
    let file_cfg = match &config_path {
        Some(path) => Some(NodeConfigFile::from_toml_file(path)?),
        None => None,
    };
    let effective_spec_path = args
        .spec
        .clone()
        .or_else(|| file_cfg.as_ref().and_then(|cfg| cfg.chain.spec.clone()));
    let resolved_spec_and_profile = match &effective_spec_path {
        Some(spec_path) => Some(registry.load_and_resolve_spec(spec_path)?),
        None => None,
    };

    let (config_path, opts) = args.resolve_with_loaded_config(config_path, file_cfg, registry)?;
    let (spec, resolved_profile) = match resolved_spec_and_profile {
        Some(pair) => pair,
        None => registry.load_and_resolve_spec(&opts.spec)?,
    };
    // Profile node-config validation hook runs strictly AFTER core config validation succeeds,
    // and still BEFORE initializing file logging or touching disk/network (Constraint #11).
    registry.validate_node_config(resolved_profile, &spec, &NodeProfileConfigView::new(&opts))?;
    let feature_registry = registry.build_feature_registry(resolved_profile, &spec)?;
    let snapshot_registry = registry.snapshot_registry(resolved_profile)?;
    // Chain HTTP route declarations of every compiled-in module are validated fail closed here,
    // still BEFORE touching disk or network; the registry is immutable thereafter.
    let http_route_registry = std::sync::Arc::new(
        crate::http_routes::ChainRouteRegistry::build(registry, resolved_profile)
            .context("invalid profile chain HTTP route registration")?,
    );

    let log_cfg = opts.log_config();
    logging::init_logging_with_config(
        &log_cfg,
        opts.cli_log_filter.as_deref(),
        opts.toml_log_filter.as_deref(),
        std::io::stderr().is_terminal(),
    )?;
    registry.log_startup_banner(resolved_profile);
    http_route_registry.log_startup_banner();
    configure_mldsa_shadow_disagreement_file(&opts.data_dir);
    log_mldsa_verifier_startup_banner();
    if let Some(path) = &config_path {
        tracing::info!(
            target: "node",
            config = %path.display(),
            backend = %opts.backend,
            engine = %opts.engine,
            peers = opts.p2p_peers.len(),
            data_dir = %opts.data_dir.display(),
            log_format = %log_cfg.format,
            status_interval_secs = log_cfg.status_interval_secs,
            log_file = ?log_cfg.file,
            "CONFIG {} ({}/{}, peers={}, data={})",
            path.display(),
            opts.backend,
            opts.engine,
            opts.p2p_peers.len(),
            opts.data_dir.display(),
        );
    }

    let timing = spec.timing;
    let allow_chain_id_override = opts.chain_id.is_some();
    let chain_id = match &opts.chain_id {
        Some(hex_id) => Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
        None => spec.network.chain_id,
    };
    let snapshot_sha256 = match &opts.snapshot_sha256 {
        Some(hex_sha) => Some(
            Checksum256::from_str(hex_sha)
                .with_context(|| format!("invalid --snapshot-sha256 hex '{hex_sha}'"))?,
        ),
        None => None,
    };

    let storage_cfg = opts.storage_config();

    let cfg = NodeRuntimeConfig {
        spec,
        chain_id,
        allow_chain_id_override,
        snapshot: opts.snapshot,
        genesis_json: opts.genesis_json,
        genesis_finalizer_keys: opts.genesis_finalizer_keys,
        reset_from_snapshot: opts.reset_from_snapshot,
        snapshot_sha256,
        allow_insecure_http: opts.allow_insecure_http,
        backend: opts.backend.into(),
        data_dir: opts.data_dir,
        redb_path: opts.redb_path,
        mdbx_path: opts.mdbx_path,
        engine: opts.engine.into(),
        p2p_listen: opts.p2p_listen,
        p2p_peers: opts.p2p_peers,
        p2p_suppress_tx_gossip: opts.p2p_suppress_tx_gossip,
        p2p_tx_isolated_peers: opts.p2p_tx_isolated_peers,
        http_listen: opts.http_listen,
        ship_listen: opts.ship_listen,
        ship_dir: opts.ship_dir,
        monitor_listen: opts.monitor_listen,
        deep_api: opts.deep_api,
        wormdb: opts.wormdb,
        state_commitment_hook: opts.state_commitment_hook,
        finality_data_history: opts.finality_data_history,
        ship_retain_blocks: opts.ship_retain_blocks,
        snapshot_dir: opts.snapshot_dir,
        snapshot_interval_blocks: opts.snapshot_interval_blocks,
        enable_admin_snapshot_api: opts.enable_admin_snapshot_api,
        io_timeout: Duration::from_secs(opts.timeout_secs),
        max_frame_bytes: opts.max_frame_bytes,
        sync_batch_size: opts.sync_batch_size,
        contracts_console: opts.contracts_console,
        p2p_keepalive_interval: Duration::from_millis(opts.p2p_keepalive_interval_ms),
        p2p_max_messages_per_sec_per_peer: opts.p2p_max_messages_per_sec_per_peer,
        p2p_inbound_admission: opts.p2p_inbound_admission,
        vote_threads: usize::from(opts.vote_threads),
    };

    let mut producer_names = Vec::with_capacity(opts.producer_names.len());
    for raw in &opts.producer_names {
        let name: Name = raw
            .parse()
            .with_context(|| format!("invalid --producer-name '{raw}'"))?;
        producer_names.push(name);
    }
    anyhow::ensure!(
        (1..=100).contains(&opts.cpu_effort_percent),
        "--cpu-effort-percent must be in 1..=100"
    );
    let runtime_options = ProducerRuntimeOptions {
        produce_block_offset_ms: opts.produce_block_offset_ms,
        max_transaction_time: opts.max_transaction_time_ms,
        cpu_effort_percent: opts.cpu_effort_percent,
        last_block_cpu_effort_percent: opts.cpu_effort_percent,
        produce_time_offset_us: opts.produce_time_offset_us,
        last_block_time_offset_us: opts.last_block_time_offset_us,
        subjective_cpu_leeway_us: Some(opts.subjective_billing.subjective_cpu_leeway_us),
        greylist_limit: opts.resource_greylist.limit,
        ..ProducerRuntimeOptions::default()
    };

    let producer_cfg = ProducerNodeConfig {
        bp: opts.bp,
        bp_config_path: config_path.clone(),
        topology: opts.topology,
        producer_names,
        signature_providers: opts.signature_providers,
        signature_provider_file: opts.signature_provider_file,
        safety_file: opts.safety_file,
        allow_non_durable_safety_store: opts.allow_non_durable_safety_store,
        enable_producer_api: opts.enable_producer_api,
        allow_remote_producer_api: opts.allow_remote_producer_api,
        producer_api_token: opts.producer_api_token,
        filter_lists: opts.filter_lists,
        resource_greylist: opts.resource_greylist,
        subjective_billing: opts.subjective_billing,
        start_paused: opts.start_paused,
        enable_stale_production: opts.enable_stale_production,
        speculative_pending_writes: opts.producer_speculative_pending_writes,
        enable_production_loop: true,
        vote_only_when_live: true,
        max_mempool_trxs: opts.max_mempool_trxs,
        runtime_options,
        ha_mesh: opts.ha_mesh,
        max_reversible_blocks: opts.max_reversible_blocks,
        block_exhausted_thresholds: opts.block_exhausted_thresholds,
        priority_lane: opts.priority_lane,
        production_pause_vote_timeout_ms: opts.production_pause_vote_timeout_ms,
        enable_account_queries: opts.enable_account_queries,
        abi_serializer_max_time_ms: opts.abi_serializer_max_time_ms,
        http_max_response_time_ms: opts.http_max_response_time_ms,
        http_max_scanned_rows: opts.http_max_scanned_rows,
        http_read_mode: opts.http_read_mode,
        light_webtransport: opts.light_webtransport,
        light_stream_allowed_origin: opts.light_stream_allowed_origin,
        http_read_view_concurrency: opts.http_read_view_concurrency,
        trx_retry: opts.trx_retry,
        read_only_trx: crate::trx_time_limits::ReadOnlyTrxOptions {
            threads: Some(opts.read_only_trx.threads),
            write_window_time_us: opts.read_only_trx.write_window_time_us,
            read_window_time_us: opts.read_only_trx.read_window_time_us,
        },
        http_route_registry: Some(http_route_registry),
        snapshot_registry: Some(snapshot_registry),
        ..ProducerNodeConfig::default()
    };

    let handle = NodeRuntime::start_with_profile_features_and_storage(
        cfg,
        producer_cfg,
        storage_cfg,
        resolved_profile,
        feature_registry,
    )
    .await?;
    let initial = handle.head_state().await?;

    // Structured operator status logger: emits at `status_interval_secs` (default 5s) when active,
    // immediately on state transitions (`SYNC` / `LIVE` / `IDLE`), and every 10s when stalled.
    let status_interval_secs = log_cfg.status_interval_secs;
    let spring_format = log_cfg.format == LogFormat::Spring;
    let mut last_head = initial.block_num;
    let mut last_emit_at = Instant::now();
    let mut last_state_tag: Option<&'static str> = None;
    let mut idle_secs: u64 = 0;
    let mut ticker = tokio::time::interval(Duration::from_secs(1));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    // Consume the immediate first tick so elapsed time is >= 1s on the first status sample.
    ticker.tick().await;

    let shutdown = wait_for_shutdown_signal();
    tokio::pin!(shutdown);

    let exit = loop {
        tokio::select! {
            sig = &mut shutdown => break sig,
            drained = handle.wait_for_drain_exit() => break drained.map(|()| "graceful-drain"),
            _ = ticker.tick() => {
                if let Ok(head) = handle.head_state().await {
                    let delta = head.block_num.saturating_sub(last_head);
                    let elapsed = last_emit_at.elapsed();
                    let elapsed_secs = elapsed.as_secs();
                    let age_ms = timing
                        .slot_to_timestamp_us(head.slot)
                        .map(|slot_us| current_unix_us().saturating_sub(slot_us) / 1_000)
                        .unwrap_or(0);
                    let state_tag = if delta == 0 {
                        idle_secs = idle_secs.saturating_add(1);
                        "IDLE"
                    } else {
                        idle_secs = 0;
                        if age_ms <= 5_000 { "LIVE" } else { "SYNC" }
                    };
                    let state_changed = last_state_tag.is_some_and(|prev| prev != state_tag);
                    let periodic_due = status_interval_secs > 0
                        && if state_tag == "IDLE" {
                            idle_secs >= status_interval_secs.max(10)
                        } else {
                            elapsed_secs >= status_interval_secs
                        };
                    // In Spring mode, every live block already emits `Received block` /
                    // `Produced block`; only log periodic SYNC progress or stale IDLE warnings.
                    let should_emit = if spring_format {
                        (state_tag == "SYNC" && periodic_due)
                            || (state_tag == "IDLE" && idle_secs >= 10 && periodic_due)
                    } else {
                        (state_changed && (state_tag != "IDLE" || idle_secs >= 5))
                            || periodic_due
                    };

                    if should_emit {
                        let mempool = handle.mempool_len().await.unwrap_or(0);
                        let peers = handle.connected_peers();
                        let id_hex = head.block_id.to_string();
                        let short_id = &id_hex[..id_hex.len().min(16)];
                        let age_str = format_block_age(age_ms);
                        let blk_per_sec = if elapsed.as_secs_f64() > 0.0 {
                            (delta as f64) / elapsed.as_secs_f64()
                        } else {
                            delta as f64
                        };
                        let ha_info = if let Some(ha) = handle.ha_mesh() {
                            ha.status().await.ok().map(|s| (s.state.as_str(), s.epoch))
                        } else {
                            None
                        };
                        logging::log_status_line(&NodeStatusLogLine {
                            state_tag,
                            block_num: head.block_num,
                            lib_block_num: head.last_irreversible_block_num,
                            blk_per_sec,
                            age_ms,
                            age_display: &age_str,
                            peers,
                            mempool,
                            ha_state: ha_info.map(|(st, _)| st),
                            ha_epoch: ha_info.map(|(_, ep)| ep),
                            short_id,
                        });
                        last_head = head.block_num;
                        last_emit_at = Instant::now();
                        last_state_tag = Some(state_tag);
                        if state_tag == "IDLE" {
                            idle_secs = 0;
                        }
                    } else if delta > 0 && last_state_tag.is_none() {
                        last_state_tag = Some(state_tag);
                    }
                }
            }
        }
    };

    let signal_name = match exit {
        Ok(name) => name,
        Err(err) => {
            // A critical thread (e.g. the chain writer) died: never report this as a graceful
            // drain. Tear down what is left and exit non-zero with the failure (PRR-078).
            tracing::error!(target: "node", error = %err, "FATAL node runtime failed: {err:#}");
            if let Err(stop_err) = handle.wait_stopped().await {
                tracing::error!(target: "node", error = %stop_err, "shutdown after runtime failure: {stop_err:#}");
            }
            return Err(err);
        }
    };

    let final_head = handle.head_state().await.ok();
    tracing::info!(
        target: "node",
        signal = signal_name,
        "STOP received {signal_name}, flushing fork_db, BlockLog & finalized state..."
    );
    handle.wait_stopped().await?;
    log_mldsa_shadow_shutdown_summary();
    if let Some(h) = final_head {
        tracing::info!(
            target: "node",
            head = h.block_num,
            lib = h.last_irreversible_block_num,
            id = %h.block_id,
            "STOP clean shutdown at head=#{} lib=#{} id={}",
            h.block_num,
            h.last_irreversible_block_num,
            h.block_id
        );
    } else {
        tracing::info!(target: "node", "STOP clean shutdown");
    }
    Ok(())
}

fn format_block_age(age_ms: i64) -> String {
    if age_ms <= 0 {
        return "  0.0s".to_owned();
    }
    if age_ms < 60_000 {
        return format!("{:5.1}s", (age_ms as f64) / 1_000.0);
    }
    let secs = age_ms / 1_000;
    if secs < 3_600 {
        return format!("{:>2}m{:02}s", secs / 60, secs % 60);
    }
    if secs < 86_400 {
        return format!("{:>2}h{:02}m", secs / 3_600, (secs % 3_600) / 60);
    }
    format!("{}d{:02}h", secs / 86_400, (secs % 86_400) / 3_600)
}

async fn wait_for_shutdown_signal() -> Result<&'static str> {
    #[cfg(windows)]
    {
        let mut ctrl_c = tokio::signal::windows::ctrl_c()
            .context("failed registering Windows Ctrl-C handler")?;
        let mut ctrl_break = tokio::signal::windows::ctrl_break()
            .context("failed registering Windows Ctrl-Break handler")?;
        let mut ctrl_close = tokio::signal::windows::ctrl_close()
            .context("failed registering Windows Ctrl-Close handler")?;
        tokio::select! {
            _ = ctrl_c.recv() => Ok("Ctrl-C"),
            _ = ctrl_break.recv() => Ok("Ctrl-Break"),
            _ = ctrl_close.recv() => Ok("Ctrl-Close"),
        }
    }
    #[cfg(unix)]
    {
        let mut sigterm = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .context("failed registering SIGTERM handler")?;
        tokio::select! {
            res = tokio::signal::ctrl_c() => {
                res.context("failed awaiting Ctrl-C shutdown signal")?;
                Ok("SIGINT")
            }
            _ = sigterm.recv() => Ok("SIGTERM"),
        }
    }
    #[cfg(not(any(windows, unix)))]
    {
        tokio::signal::ctrl_c()
            .await
            .context("failed awaiting Ctrl-C shutdown signal")?;
        Ok("Ctrl-C")
    }
}

fn run_keygen_cmd(args: KeygenArgs) -> Result<()> {
    let mut entropy = Zeroizing::new([0u8; 32]);
    getrandom::fill(entropy.as_mut()).map_err(|e| anyhow::anyhow!("OS CSPRNG error: {e}"))?;

    let (kind_label, public_key, private_key, pop, lms_meta) = match args.kind {
        KeygenKind::Bls => {
            let sk = bls_secret_key_from_seed(entropy.as_slice())
                .map_err(|e| anyhow::anyhow!("BLS keygen failed: {e}"))?;
            let pk = bls_public_key_from_secret(&sk)
                .map_err(|e| anyhow::anyhow!("BLS public key derivation failed: {e}"))?;
            let proof = bls_pop_prove(&sk)
                .map_err(|e| anyhow::anyhow!("BLS PoP generation failed: {e}"))?;
            let verified = bls_verify_pop(&pk, &proof)
                .map_err(|e| anyhow::anyhow!("BLS PoP self-verify failed: {e}"))?;
            anyhow::ensure!(verified, "generated BLS PoP failed self-verification");
            (
                "bls",
                bls_public_key_to_str(&pk),
                Zeroizing::new(bls_secret_key_to_str(&sk)),
                Some(bls_signature_to_str(&proof)),
                None,
            )
        }
        KeygenKind::K1 => {
            let sk = PrivateKey::from_k1_bytes(*entropy)
                .map_err(|e| anyhow::anyhow!("K1 keygen failed: {e}"))?;
            let pk = format_ecdsa_public_key(&sk.public_key())
                .map_err(|e| anyhow::anyhow!("K1 public key format failed: {e}"))?;
            ("k1", pk, Zeroizing::new(sk.to_pvt_string()), None, None)
        }
        KeygenKind::R1 => {
            let sk = PrivateKey::from_r1_bytes(*entropy)
                .map_err(|e| anyhow::anyhow!("R1 keygen failed: {e}"))?;
            let pk = format_ecdsa_public_key(&sk.public_key())
                .map_err(|e| anyhow::anyhow!("R1 public key format failed: {e}"))?;
            ("r1", pk, Zeroizing::new(sk.to_pvt_string()), None, None)
        }
        KeygenKind::Mldsa => {
            let sk = MlDsaSecretKey::generate_from_seed(&entropy);
            let pk = sk.public_key();
            let proof = sk
                .sign_pop()
                .map_err(|e| anyhow::anyhow!("ML-DSA-87 PoP generation failed: {e}"))?;
            let verified = mldsa_verify_pop(&pk, &proof)
                .map_err(|e| anyhow::anyhow!("ML-DSA-87 PoP self-verify failed: {e}"))?;
            anyhow::ensure!(verified, "generated ML-DSA-87 PoP failed self-verification");
            (
                "mldsa",
                pk.to_pub_string(),
                Zeroizing::new(sk.to_pvt_string()),
                Some(proof.to_sig_string()),
                None,
            )
        }
        KeygenKind::Mldsa65 => {
            let sk = MlDsa65SecretKey::generate_from_seed(&entropy);
            let pk = sk.public_key();
            let proof = sk
                .sign_pop()
                .map_err(|e| anyhow::anyhow!("ML-DSA-65 PoP generation failed: {e}"))?;
            let verified = mldsa65_verify_pop(&pk, &proof)
                .map_err(|e| anyhow::anyhow!("ML-DSA-65 PoP self-verify failed: {e}"))?;
            anyhow::ensure!(verified, "generated ML-DSA-65 PoP failed self-verification");
            (
                "mldsa65",
                pk.to_pub_string(),
                Zeroizing::new(sk.to_pvt_string()),
                Some(proof.to_sig_string()),
                None,
            )
        }
        KeygenKind::Fndsa512 => {
            let sk = FnDsa512SecretKey::generate_from_seed(&entropy);
            let pk = sk.public_key();
            let proof = sk
                .sign_pop()
                .map_err(|e| anyhow::anyhow!("FN-DSA-512 PoP generation failed: {e}"))?;
            let verified = fndsa512_verify_pop(&pk, &proof)
                .map_err(|e| anyhow::anyhow!("FN-DSA-512 PoP self-verify failed: {e}"))?;
            anyhow::ensure!(
                verified,
                "generated FN-DSA-512 PoP failed self-verification"
            );
            (
                "fndsa512",
                pk.to_pub_string(),
                Zeroizing::new(sk.to_pvt_string()),
                Some(proof.to_sig_string()),
                None,
            )
        }
        KeygenKind::Fndsa1024 => {
            let sk = FnDsa1024SecretKey::generate_from_seed(&entropy);
            let pk = sk.public_key();
            let proof = sk
                .sign_pop()
                .map_err(|e| anyhow::anyhow!("FN-DSA-1024 PoP generation failed: {e}"))?;
            let verified = fndsa1024_verify_pop(&pk, &proof)
                .map_err(|e| anyhow::anyhow!("FN-DSA-1024 PoP self-verify failed: {e}"))?;
            anyhow::ensure!(
                verified,
                "generated FN-DSA-1024 PoP failed self-verification"
            );
            (
                "fndsa1024",
                pk.to_pub_string(),
                Zeroizing::new(sk.to_pvt_string()),
                Some(proof.to_sig_string()),
                None,
            )
        }
        KeygenKind::Lms => {
            let tree = match args.lms_height {
                5 => LmsTreeParam::H5,
                10 => LmsTreeParam::H10,
                15 => LmsTreeParam::H15,
                20 => LmsTreeParam::H20,
                25 => LmsTreeParam::H25,
                other => {
                    bail!("unsupported --lms-height {other} (expected 5, 10, 15, 20, or 25)")
                }
            };
            let ots = match args.lms_winternitz {
                4 => LmotsParam::Sha256N32W4,
                8 => LmotsParam::Sha256N32W8,
                other => bail!("unsupported --lms-winternitz {other} (expected 4 or 8)"),
            };
            let mut tree_id = [0u8; 16];
            getrandom::fill(&mut tree_id)
                .map_err(|e| anyhow::anyhow!("OS CSPRNG error generating LMS tree ID: {e}"))?;
            let param_set = LmsParamSet::new(tree, ots);
            let mut state = LmsSecretState::from_seed(&entropy, tree_id, param_set)
                .map_err(|e| anyhow::anyhow!("LMS keygen failed: {e}"))?;
            let pk = state.public_key();
            // CRITICAL: compute PoP (consuming leaf q = 0) BEFORE encoding `PVT_LMS_` so the
            // persisted private state advances `next_leaf_index` to 1 and never reuses leaf 0.
            let proof = state
                .sign_pop()
                .map_err(|e| anyhow::anyhow!("LMS PoP generation failed: {e}"))?;
            let verified = lms_verify_pop(&pk, &proof)
                .map_err(|e| anyhow::anyhow!("LMS PoP self-verify failed: {e}"))?;
            anyhow::ensure!(verified, "generated LMS PoP failed self-verification");
            (
                "lms",
                pk.to_pub_string(),
                Zeroizing::new(state.to_pvt_string()),
                Some(proof.to_sig_string()),
                Some((
                    args.lms_height,
                    args.lms_winternitz,
                    state.leaves_remaining(),
                    state.max_leaves(),
                )),
            )
        }
    };

    if let Some(path) = &args.provider_out {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            std::fs::create_dir_all(parent)
                .with_context(|| format!("failed creating directory {}", parent.display()))?;
        }
        let mut file = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(path)
            .with_context(|| format!("failed opening provider file {}", path.display()))?;
        use std::io::Write as _;
        writeln!(file, "{public_key}=KEY:{}", private_key.as_str())
            .with_context(|| format!("failed writing provider entry to {}", path.display()))?;
        file.sync_all()
            .with_context(|| format!("failed syncing provider file {}", path.display()))?;
    }

    if args.json {
        let mut obj = serde_json::Map::new();
        obj.insert(
            "type".to_owned(),
            serde_json::Value::String(kind_label.to_owned()),
        );
        obj.insert(
            "public_key".to_owned(),
            serde_json::Value::String(public_key.clone()),
        );
        if let Some(p) = &pop {
            obj.insert(
                "proof_of_possession".to_owned(),
                serde_json::Value::String(p.clone()),
            );
        }
        if let Some((height, winternitz, remaining, max_leaves)) = lms_meta {
            obj.insert("lms_height".to_owned(), serde_json::Value::from(height));
            obj.insert(
                "lms_winternitz".to_owned(),
                serde_json::Value::from(winternitz),
            );
            obj.insert(
                "lms_leaves_remaining".to_owned(),
                serde_json::Value::from(remaining),
            );
            obj.insert(
                "lms_max_leaves".to_owned(),
                serde_json::Value::from(max_leaves),
            );
        }
        if let Some(path) = &args.provider_out {
            obj.insert(
                "provider_out".to_owned(),
                serde_json::Value::String(path.display().to_string()),
            );
        } else {
            obj.insert(
                "private_key".to_owned(),
                serde_json::Value::String(private_key.as_str().to_owned()),
            );
        }
        println!("{}", serde_json::to_string_pretty(&obj)?);
    } else {
        println!("public_key: {public_key}");
        if let Some(p) = &pop {
            println!("proof_of_possession: {p}");
        }
        if let Some((height, winternitz, remaining, max_leaves)) = lms_meta {
            println!(
                "lms_params: H{height}/W{winternitz} (leaves_remaining={remaining}/{max_leaves})"
            );
        }
        if let Some(path) = &args.provider_out {
            println!("provider_appended: {}", path.display());
        } else {
            println!("private_key: {}", private_key.as_str());
        }
    }
    Ok(())
}

fn execute_init_genesis(
    args: InitGenesisArgs,
    registry: &ProfileRegistry<'_>,
) -> Result<InitGenesisReport> {
    let (spec, resolved_profile) = registry.load_and_resolve_spec(&args.spec)?;
    registry.log_startup_banner(resolved_profile);
    let resolved = load_and_resolve_genesis(&args.genesis_json, &spec, &args.finalizer_keys)?;
    if let Some(hex_id) = &args.chain_id {
        let expected = Checksum256::from_str(hex_id)
            .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?;
        anyhow::ensure!(
            expected == resolved.chain_id,
            "explicit --chain-id {expected} does not match canonical genesis.json chain_id {}",
            resolved.chain_id
        );
    }
    write_genesis_v8_snapshot_atomic(&resolved, &args.out)
}

fn run_init_genesis_cmd(args: InitGenesisArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    let as_json = args.json;
    let report = execute_init_genesis(args, registry)?;
    if as_json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("snapshot_out: {}", report.snapshot_out.display());
        println!("chain_id: {}", report.chain_id);
        println!("genesis_block_num: {}", report.genesis_block_num);
        println!("genesis_block_id: {}", report.genesis_block_id);
        println!(
            "genesis_timestamp: {} (slot={})",
            report.genesis_timestamp, report.genesis_slot
        );
        println!("initial_key: {}", report.initial_key);
        println!("initial_producers: {}", report.initial_producers.join(", "));
        println!(
            "finalizers: {} (threshold={}/{})",
            report.finalizer_count, report.finalizer_threshold, report.finalizer_total_weight
        );
        println!("activated_features: {}", report.activated_features_count);
        println!(
            "whitelisted_intrinsics: {}",
            report.whitelisted_intrinsics_count
        );
        println!("snapshot_sha256: {}", report.snapshot_sha256);
        if report.uncompressed_sha256 != report.snapshot_sha256 {
            println!("uncompressed_sha256: {}", report.uncompressed_sha256);
        }
        println!(
            "size_bytes: {} (uncompressed={}, rows={})",
            report.file_bytes, report.uncompressed_bytes, report.total_rows
        );
    }
    Ok(())
}

fn run_snapshot_sign_with_prober(
    sign_args: SnapshotSignArgs,
    prober: Arc<dyn DiskSpaceProber>,
) -> Result<()> {
    let disk_guard_cfg = sign_args.disk_guard.resolve_disk_guard_config()?;
    let out_path = sign_args
        .out
        .unwrap_or_else(|| default_manifest_path(&sign_args.file));
    let out_parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| std::path::Path::new("."));
    let disk_targets = collect_output_targets(&[(DiskGuardRole::SnapshotDir, out_parent)]);
    let disk_guard = PeriodicDiskGuard::start(disk_targets, prober, disk_guard_cfg)?;

    let sk = load_mldsa_signing_key_from_provider_file(
        &sign_args.key_file,
        sign_args.pubkey.as_deref(),
    )?;
    let manifest = sign_artifact_file(
        &sign_args.file,
        &sk,
        sign_args.chain_id.as_deref(),
        sign_args.block_num,
    )?;
    disk_guard.check()?;
    write_manifest_file(&out_path, &manifest)?;

    if sign_args.json {
        let mut val = serde_json::to_value(&manifest)?;
        if let Some(obj) = val.as_object_mut() {
            obj.insert(
                "manifest_out".to_owned(),
                serde_json::Value::String(out_path.display().to_string()),
            );
        }
        println!("{}", serde_json::to_string_pretty(&val)?);
    } else {
        println!("manifest_out: {}", out_path.display());
        println!("artifact_name: {}", manifest.artifact_name);
        println!("size_bytes: {}", manifest.size_bytes);
        println!("sha256: {}", manifest.sha256);
        println!("sha384: {}", manifest.sha384);
        println!("pub_mldsa: {}", manifest.pub_mldsa);
    }
    Ok(())
}

fn run_snapshot_cmd(args: SnapshotArgs) -> Result<()> {
    match args.command {
        SnapshotCommands::Sign(sign_args) => {
            run_snapshot_sign_with_prober(sign_args, Arc::new(OsDiskSpaceProber))
        }
        SnapshotCommands::Verify(verify_args) => {
            let report = verify_artifact_manifest_file(
                &verify_args.file,
                &verify_args.manifest,
                verify_args.pubkey.as_deref(),
            )?;
            if verify_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!("verified: {}", report.verified);
                println!("artifact_name: {}", report.artifact_name);
                println!("size_bytes: {}", report.size_bytes);
                println!("sha256: {}", report.sha256);
                println!("sha384: {}", report.sha384);
                println!("pub_mldsa: {}", report.pub_mldsa);
            }
            Ok(())
        }
    }
}

/// Parses the operator's log filter, falling back to [`DEFAULT_LOG_FILTER`]. Returns the
/// rejected directive and parse error when `raw` is present but invalid.
fn log_filter_from_env(raw: Option<&str>) -> (EnvFilter, Option<String>) {
    logging::parse_log_filter(raw)
}

/// Builds the process log subscriber: human-readable lines on `writer`, filtered by `filter`.
fn log_subscriber<W>(filter: EnvFilter, writer: W, ansi: bool) -> impl Subscriber + Send + Sync
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    logging::build_single_writer_subscriber(LogFormat::Compact, filter, writer, ansi)
}

/// Installs the default process-wide `tracing` subscriber (PRR-063) for CLI subcommands that do
/// not load a node TOML logging section. Logs go to stderr, leaving stdout to command output.
fn init_logging() {
    let raw = std::env::var(LOG_FILTER_ENV).ok();
    let (filter, rejected) = log_filter_from_env(raw.as_deref());
    let ansi = std::io::stderr().is_terminal();
    if let Err(err) = log_subscriber(filter, std::io::stderr, ansi).try_init() {
        eprintln!("WARN   logging subscriber not installed: {err}");
        return;
    }
    if let Some(rejected) = rejected {
        tracing::warn!(
            "ignoring invalid {LOG_FILTER_ENV} {rejected}; using {DEFAULT_LOG_FILTER:?}"
        );
    }
}

/// Runs an already-parsed [`Cli`] command with the compiled-in profile `modules`.
///
/// Builds the immutable startup [`ProfileRegistry`] **once** before any command inspects or
/// modifies disk or binds any network socket. Every subcommand that loads a chain spec resolves
/// it through this registry and fails closed on unknown or invalid profiles.
pub async fn run(cli: Cli, modules: &[&dyn ProfileModule]) -> Result<()> {
    let registry = ProfileRegistry::new(modules)?;
    run_with_registry(cli, &registry).await
}

/// Runs an already-parsed [`Cli`] command against an already-constructed immutable
/// [`ProfileRegistry`].
pub async fn run_with_registry(cli: Cli, registry: &ProfileRegistry<'_>) -> Result<()> {
    match cli.command {
        Some(Commands::Run(args)) => run_full_node_cmd(*args, registry).await,
        Some(Commands::Witness(args)) => run_witness_cmd(args).await,
        Some(Commands::LightClient(args)) => {
            init_logging();
            run_light_client(args, registry).await
        }
        Some(Commands::Replay(args)) => {
            init_logging();
            run_replay_cmd(args, registry).await
        }
        Some(Commands::Shadow(args)) => {
            init_logging();
            run_shadow_cmd(args, registry).await
        }
        Some(Commands::BpPeering(cmd)) => cmd.run(),
        Some(Commands::Topology(cmd)) => cmd.run().await,
        Some(Commands::Keygen(args)) => {
            init_logging();
            run_keygen_cmd(args)
        }
        Some(Commands::InitGenesis(args)) => {
            init_logging();
            run_init_genesis_cmd(args, registry)
        }
        Some(Commands::Snapshot(args)) => {
            init_logging();
            run_snapshot_cmd(args)
        }
        Some(Commands::Drain(args)) => {
            init_logging();
            run_drain_cmd(args).await
        }
        Some(Commands::Ha(args)) => {
            init_logging();
            run_ha_cmd(args).await
        }
        Some(Commands::Blocks(args)) => {
            init_logging();
            run_blocks_cmd(args, registry).await
        }
        Some(Commands::Ship(args)) => {
            init_logging();
            run_ship_cmd(args, registry).await
        }
        None => {
            init_logging();
            run_scaffold(cli, registry)
        }
    }
}

/// `blocks repack` / `ship repack` verification mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum RepackVerifyArg {
    /// Hash source bytes during conversion; phase 2 reads only the destination.
    Digest,
    /// Re-read source and destination independently.
    Full,
}

fn repack_verify_mode(flag: Option<RepackVerifyArg>) -> RepackVerifyMode {
    match flag {
        None => RepackVerifyMode::Off,
        Some(RepackVerifyArg::Digest) => RepackVerifyMode::Digest,
        Some(RepackVerifyArg::Full) => RepackVerifyMode::Full,
    }
}

fn format_repack_summary(
    kind: &str,
    from: RepackFormat,
    to: RepackFormat,
    report: &RepackReport,
) -> String {
    format!(
        "REPACK {kind} ({from} -> {to})\n\
         blocks_processed:  {} (#{}..=#{})\n\
         bytes:             {} -> {}\n\
         compression_ratio: {:.2}x\n\
         verified_blocks:   {}\n\
         elapsed_ms:        {}",
        report.blocks_processed,
        report.first_block_num,
        report.last_block_num,
        report.src_bytes,
        report.dst_bytes,
        report.compression_ratio,
        report.verified_blocks,
        report.elapsed_ms,
    )
}

async fn run_blocks_cmd(args: BlocksArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    match args.command {
        BlocksCommands::Inspect { chain_spec, input } => {
            use std::io::Read as _;
            let (spec, resolved_profile) = registry.load_and_resolve_spec(&chain_spec)?;
            registry.log_startup_banner(resolved_profile);
            let mut bytes = Vec::new();
            let limit = antelope_primitives::MAX_SIZE_OF_BYTE_ARRAYS;
            std::fs::File::open(&input)
                .with_context(|| format!("opening block {}", input.display()))?
                .take(limit as u64 + 1)
                .read_to_end(&mut bytes)?;
            anyhow::ensure!(bytes.len() <= limit, "block exceeds {limit} bytes");
            let block = <antelope_primitives::SignedBlock as antelope_primitives::FcDecode>::from_fc_bytes_exact(
                &bytes,
                "signed block",
            )?;
            anyhow::ensure!(
                block.compute_transaction_mroot()? == block.signed_header.header.transaction_mroot,
                "transaction root does not match signed header"
            );
            println!(
                "{}",
                serde_json::json!({
                    "profile": resolved_profile.profile_id(),
                    "validation_scope": "decode_and_transaction_mroot_only",
                    "producer_signature_verified": false,
                    "qc_verified": false,
                    "system_account": spec.identity.system_account.to_string(),
                    "block_num": block.block_num(),
                    "id": block.block_id()?.to_string(),
                    "transactions": block.transactions.len(),
                    "transaction_mroot": block.signed_header.header.transaction_mroot.to_string(),
                })
            );
            Ok(())
        }
        BlocksCommands::Repack(repack_args) => {
            let disk_guard = repack_args.disk_guard.resolve_disk_guard_config()?;
            let chain_id = match &repack_args.chain_id {
                Some(hex_id) => Some(
                    Checksum256::from_str(hex_id)
                        .with_context(|| format!("invalid --chain-id hex '{hex_id}'"))?,
                ),
                None => None,
            };
            let src_format: RepackFormat = repack_args.from.into();
            let dst_format: RepackFormat = repack_args.to.into();
            let opts = RepackBlocksOptions {
                src_dir: repack_args.src,
                dst_dir: repack_args.dst,
                src_format,
                dst_format,
                from_block: repack_args.from_block,
                to_block: repack_args.to_block,
                stride: repack_args.stride,
                max_retained_files: repack_args.max_retained_files,
                archive_dir: repack_args.archive_dir,
                chain_id,
                zstd_level: repack_args.zstd_level,
                frame_blocks: repack_args.frame_blocks,
                verify: repack_verify_mode(repack_args.verify),
                resume: repack_args.resume,
                disk_guard,
            };
            let report = if repack_args.jobs == 1 {
                repack_blocks_with_progress(
                    &opts,
                    ProgressReporter::stderr(DEFAULT_PROGRESS_INTERVAL),
                )
            } else {
                repack_blocks_with_progress_and_jobs(
                    &opts,
                    ProgressReporter::stderr(DEFAULT_PROGRESS_INTERVAL),
                    repack_args.jobs,
                )
            }
            .context("blocks repack failed")?;
            if repack_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{}",
                    format_repack_summary("blocks", src_format, dst_format, &report)
                );
            }
            Ok(())
        }
        BlocksCommands::Repair(repair_args) => {
            let opts = repair_args.to_options_with_registry(registry)?;
            let report = repair_block_log(&opts)
                .with_context(|| format!("blocks repair failed for '{}'", opts.dir.display()))?;
            if repair_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                let range = match (report.first_block_num, report.last_block_num) {
                    (Some(first), Some(last)) => format!("blocks {first}..={last}"),
                    _ => "no blocks".to_owned(),
                };
                println!(
                    "blocks repair: {} log in {} now holds {range} ({} block(s)); {} byte(s)                      truncated; originals copied to {}",
                    report.format,
                    report.dir.display(),
                    report.block_count,
                    report.truncated_bytes,
                    report.backup_dir.display()
                );
            }
            Ok(())
        }
    }
}

async fn execute_ship_diff(args: ShipDiffArgs) -> Result<i32> {
    let cfg = args.to_config();
    let report = match run_ship_diff(&cfg).await {
        Ok(report) => report,
        Err(err) => {
            eprintln!("ship diff error: {err}");
            return Ok(2);
        }
    };
    let to_stdout = args.json_out.as_deref() == Some(std::path::Path::new("-"));
    if to_stdout {
        eprintln!("{}", report.summary());
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        println!("{}", report.summary());
        if let Some(path) = args.json_out.as_ref() {
            if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                std::fs::create_dir_all(parent)?;
            }
            std::fs::write(path, serde_json::to_vec_pretty(&report)?)
                .with_context(|| format!("failed writing JSON report to '{}'", path.display()))?;
        }
    }
    Ok(report.exit_code())
}

async fn run_ship_diff_cmd(args: ShipDiffArgs) -> Result<()> {
    let code = execute_ship_diff(args).await?;
    if code != 0 {
        std::process::exit(code);
    }
    Ok(())
}

async fn run_ship_cmd(args: ShipArgs, registry: &ProfileRegistry<'_>) -> Result<()> {
    match args.command {
        ShipCommands::Backfill(args) => {
            let (spec, resolved_profile) = registry.load_and_resolve_spec(&args.chain_spec)?;
            registry.log_startup_banner(resolved_profile);
            let disk_guard = args.disk_guard.resolve_disk_guard_config()?;
            let json = std::fs::read_to_string(&args.genesis_json)
                .with_context(|| format!("reading {}", args.genesis_json.display()))?;
            let genesis = crate::genesis::resolve_legacy_spring_genesis(&json, &spec, None)?;
            let dir = args.ship_dir.clone();
            let stop = args.stop_block;
            crate::backfill_ship_with_profile_and_progress(
                crate::ShipBackfillOptions {
                    spec,
                    genesis,
                    streams: args.streams(),
                    blocks_dir: args.blocks_dir,
                    blocks_retained_dir: args.blocks_retained_dir,
                    ship_dir: args.ship_dir,
                    stop_block: stop,
                    engine: args.engine.into(),
                    trace_debug_mode: args.trace_history_debug_mode,
                    disk_guard,
                },
                Arc::new(OsDiskSpaceProber),
                resolved_profile,
                ProgressReporter::stderr(DEFAULT_PROGRESS_INTERVAL),
            )?;
            println!(
                "Wrote SHiP blocks #1 through #{stop} to {}",
                dir.join("retained").display()
            );
            Ok(())
        }
        ShipCommands::Diff(diff_args) => run_ship_diff_cmd(diff_args).await,
        ShipCommands::Repair(repair_args) => run_ship_repair_cmd(&repair_args),
        ShipCommands::Repack(repack_args) => {
            let disk_guard = repack_args.disk_guard.resolve_disk_guard_config()?;
            let src_format: RepackFormat = repack_args.from.into();
            let dst_format: RepackFormat = repack_args.to.into();
            let opts = RepackShipOptions {
                src_dir: repack_args.src,
                dst_dir: repack_args.dst,
                src_format,
                dst_format,
                from_block: repack_args.from_block,
                to_block: repack_args.to_block,
                stride: repack_args.stride,
                max_retained_files: repack_args.max_retained_files,
                archive_dir: repack_args.archive_dir,
                zlib_level: repack_args.zlib_level,
                include_raw_block: !repack_args.no_raw_block,
                zstd_level: repack_args.zstd_level,
                frame_blocks: repack_args.frame_blocks,
                verify: repack_verify_mode(repack_args.verify),
                resume: repack_args.resume,
                disk_guard,
            };
            let report = if repack_args.jobs == 1 {
                repack_ship_with_progress(
                    &opts,
                    ProgressReporter::stderr(DEFAULT_PROGRESS_INTERVAL),
                )
            } else {
                repack_ship_with_progress_and_jobs(
                    &opts,
                    ProgressReporter::stderr(DEFAULT_PROGRESS_INTERVAL),
                    repack_args.jobs,
                )
            }
            .context("ship repack failed")?;
            if repack_args.json {
                println!("{}", serde_json::to_string_pretty(&report)?);
            } else {
                println!(
                    "{}",
                    format_repack_summary("ship", src_format, dst_format, &report)
                );
            }
            Ok(())
        }
    }
}

fn run_ship_repair_cmd(args: &ShipRepairArgs) -> Result<()> {
    let opts = args.to_options();
    let report = repair_ship_store(&opts)
        .with_context(|| format!("ship repair failed for '{}'", opts.dir.display()))?;
    if args.json {
        println!("{}", serde_json::to_string_pretty(&report)?);
    } else {
        let range = match (report.first_block_num, report.last_block_num) {
            (Some(first), Some(last)) => format!("blocks {first}..={last}"),
            _ => "no blocks".to_owned(),
        };
        println!(
            "ship repair: {} history in {} now holds {range} ({} block(s)); {} byte(s)              truncated; originals copied to {}",
            report.format,
            report.dir.display(),
            report.block_count,
            report.truncated_bytes,
            report.backup_dir.display()
        );
    }
    Ok(())
}

async fn run_witness_cmd(args: WitnessArgs) -> Result<()> {
    let format = args.log_format.unwrap_or(LogFormat::Compact);
    let log_cfg = LogConfig {
        format,
        filter: args.log_filter.clone(),
        file: args.log_file,
        rotation: args.log_rotation.unwrap_or(LogRotation::Daily),
        max_size_mb: args.log_max_size_mb.unwrap_or(DEFAULT_LOG_MAX_SIZE_MB),
        max_files: args.log_max_files.unwrap_or(DEFAULT_LOG_MAX_FILES),
        status_interval_secs: 0,
        produced_blocks: ProducedBlockLogMode::default_for(format),
    };
    logging::init_logging_with_config(
        &log_cfg,
        args.log_filter.as_deref(),
        None,
        std::io::stderr().is_terminal(),
    )?;
    let mut cfg = crate::ha_mesh::witness::load_witness_config_file(&args.config)?;
    if let Some(listen) = args.listen {
        cfg.listen = listen;
    }
    crate::ha_mesh::run_witness_daemon(cfg, args.http_status_listen).await
}

async fn run_ha_cmd(args: HaArgs) -> Result<()> {
    match args.action {
        HaCommand::Keygen { out } => {
            let sk = antelope_crypto::MeshIdentitySecret::generate()?;
            let pk = sk.public_key();
            if let Some(path) = out {
                if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)?;
                }
                std::fs::write(&path, format!("{}\n", sk.to_prefixed_hex()))
                    .with_context(|| format!("failed writing mesh key to '{}'", path.display()))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
                println!("public_key: {}", pk.to_prefixed_hex());
                println!("identity_key_file: {}", path.display());
            } else {
                println!("public_key:  {}", pk.to_prefixed_hex());
                println!("private_key: {}", sk.to_prefixed_hex());
            }
            Ok(())
        }
        HaCommand::Status { endpoint, json } => {
            let base = endpoint.trim_end_matches('/');
            let url = format!("{base}/v1/ha/status");
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()?;
            let resp = client
                .get(&url)
                .send()
                .await
                .with_context(|| format!("GET {url} failed"))?;
            if !resp.status().is_success() {
                let code = resp.status();
                let body = resp.text().await.unwrap_or_default();
                anyhow::bail!("GET {url} returned HTTP {code}: {body}");
            }
            let st: crate::ha_mesh::HaMeshStatus = resp.json().await?;
            if json {
                println!("{}", serde_json::to_string_pretty(&st)?);
            } else {
                println!(
                    "HA     cluster={} node={} role={} state={} epoch={} leader={} quorum={}/{} signing={} lease={}ms fsi_seq={}",
                    st.cluster_id,
                    st.node_id,
                    st.static_role.as_str(),
                    st.state.as_str(),
                    st.epoch,
                    st.leader_id.as_deref().unwrap_or("-"),
                    st.connected_voting_nodes,
                    st.quorum_size,
                    st.signing_allowed,
                    st.lease_remaining_ms,
                    st.fsi_seq
                );
                for p in &st.peers {
                    println!(
                        "  peer {:<16} role={:<8} connected={:<5} rtt={}ms fsi_seq={} addr={}",
                        p.id,
                        p.role.as_str(),
                        p.connected,
                        p.last_rtt_ms
                            .map(|v| v.to_string())
                            .unwrap_or_else(|| "-".to_owned()),
                        p.last_fsi_seq,
                        p.address
                    );
                }
            }
            Ok(())
        }
        HaCommand::Handoff {
            endpoint,
            target,
            min_quiet_seconds,
            wait,
            timeout_secs,
        } => {
            let base = endpoint.trim_end_matches('/');
            let url = format!("{base}/v1/ha/handoff");
            let client = reqwest::Client::builder()
                .timeout(Duration::from_secs(5))
                .build()?;
            let req = crate::ha_mesh::HaHandoffRequest {
                target: target.clone(),
                min_quiet_seconds,
            };
            let resp = client
                .post(&url)
                .json(&req)
                .send()
                .await
                .with_context(|| format!("POST {url} failed"))?;
            if !resp.status().is_success() {
                let code = resp.status();
                let body = resp.text().await.unwrap_or_default();
                anyhow::bail!("POST {url} returned HTTP {code}: {body}");
            }
            let out: crate::ha_mesh::HaHandoffResponse = resp.json().await?;
            println!(
                "HA     handoff accepted={} from={} target={} epoch={} state={} ({})",
                out.accepted,
                out.from_node,
                out.target_node,
                out.current_epoch,
                out.state.as_str(),
                out.message
            );
            if wait {
                let deadline = std::time::Instant::now() + Duration::from_secs(timeout_secs);
                let status_url = format!("{base}/v1/ha/status");
                loop {
                    tokio::time::sleep(Duration::from_millis(250)).await;
                    if std::time::Instant::now() >= deadline {
                        anyhow::bail!(
                            "timed out after {timeout_secs}s waiting for handoff to complete"
                        );
                    }
                    if let Ok(r) = client.get(&status_url).send().await
                        && let Ok(st) = r.json::<crate::ha_mesh::HaMeshStatus>().await
                        && st.state == crate::ha_mesh::HaRoleState::Standby
                        && !st.signing_allowed
                        && st.leader_id.as_deref() == Some(target.as_str())
                    {
                        println!(
                            "HA     handoff complete: leader={} epoch={} (this node is now hot standby)",
                            target, st.epoch
                        );
                        break;
                    }
                }
            }
            Ok(())
        }
        HaCommand::ThresholdKeygen {
            threshold,
            shares,
            out_dir,
            split_existing_key_file,
        } => {
            let key_shares = match split_existing_key_file {
                Some(path) => {
                    let raw = std::fs::read_to_string(&path).with_context(|| {
                        format!("failed reading existing BLS key file '{}'", path.display())
                    })?;
                    let pvt_str = raw
                        .lines()
                        .map(str::trim)
                        .find(|l| !l.is_empty() && !l.starts_with('#') && l.contains("PVT_BLS_"))
                        .and_then(|l| l.split("KEY:").last().or(Some(l)))
                        .map(str::trim)
                        .ok_or_else(|| {
                            anyhow::anyhow!("no PVT_BLS_ secret key found in '{}'", path.display())
                        })?;
                    let mut sk = antelope_crypto::bls_secret_key_from_str(pvt_str)?;
                    let res = antelope_crypto::split_bls_secret_key(&sk, threshold, shares);
                    zeroize::Zeroize::zeroize(&mut sk);
                    res?
                }
                None => antelope_crypto::generate_threshold_bls_dealer(threshold, shares)?,
            };
            std::fs::create_dir_all(&out_dir)?;
            for sh in &key_shares {
                let path = out_dir.join(format!("share-{}.json", sh.share_index));
                std::fs::write(&path, format!("{}\n", sh.to_json_pretty()?))?;
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
                }
            }
            let first = &key_shares[0];
            println!(
                "threshold:        {}-of-{}",
                first.threshold, first.total_shares
            );
            println!(
                "group_public_key: {}",
                antelope_crypto::bls_public_key_to_str(&first.group_public_key)
            );
            println!(
                "group_pop:        {}",
                antelope_crypto::bls_signature_to_str(&first.group_pop)
            );
            println!(
                "shares_written:   {} (in {})",
                key_shares.len(),
                out_dir.display()
            );
            Ok(())
        }
        HaCommand::ThresholdVerify { share } => {
            let raw = std::fs::read_to_string(&share)
                .with_context(|| format!("failed reading share file '{}'", share.display()))?;
            let parsed = antelope_crypto::BlsKeyShare::from_json_str(&raw)?;
            println!("verified:         true (Feldman VSS + Spring PoP valid)");
            println!(
                "share_index:      {}/{}",
                parsed.share_index, parsed.total_shares
            );
            println!(
                "threshold:        {}-of-{}",
                parsed.threshold, parsed.total_shares
            );
            println!(
                "group_public_key: {}",
                antelope_crypto::bls_public_key_to_str(&parsed.group_public_key)
            );
            Ok(())
        }
    }
}

async fn run_drain_cmd(args: DrainArgs) -> Result<()> {
    let base = args.endpoint.trim_end_matches('/');
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(5))
        .build()
        .context("failed building HTTP client for drain command")?;

    let status: ProducerDrainStatus = if args.status {
        let url = format!("{base}/v1/producer/drain_status");
        let resp = client
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url} failed"))?;
        if !resp.status().is_success() {
            let code = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("GET {url} returned HTTP {code}: {text}");
        }
        resp.json()
            .await
            .with_context(|| format!("invalid JSON from GET {url}"))?
    } else {
        let url = format!("{base}/v1/producer/drain");
        let req = ProducerDrainRequest {
            min_quiet_seconds: Some(args.min_quiet_seconds),
            cancel: args.cancel,
        };
        let resp = client
            .post(&url)
            .json(&req)
            .send()
            .await
            .with_context(|| format!("POST {url} failed"))?;
        if !resp.status().is_success() {
            let code = resp.status();
            let text = resp.text().await.unwrap_or_default();
            bail!("POST {url} returned HTTP {code}: {text}");
        }
        resp.json()
            .await
            .with_context(|| format!("invalid JSON from POST {url}"))?
    };

    if args.json {
        println!("{}", serde_json::to_string_pretty(&status)?);
    } else {
        let window_desc = if status.in_own_round {
            format!(
                "in own round ({} slot(s) remaining)",
                status.remaining_round_slots
            )
        } else if let Some(secs) = status.seconds_until_own_round {
            format!("next own round in {secs:.1}s")
        } else {
            "not in active producer schedule".to_owned()
        };
        println!(
            "DRAIN  state={:?} head=#{} lib=#{} producer_paused={} finalizer_paused={} ({window_desc})",
            status.state,
            status.head_block_num,
            status.lib_block_num,
            status.producer_paused,
            status.finalizer_paused
        );
        if let Some(waiting) = &status.exit_waiting {
            println!("DRAIN  {waiting}");
        }
    }

    if args.wait && !args.status && !args.cancel {
        let deadline = std::time::Instant::now() + Duration::from_secs(args.timeout_secs);
        let poll_url = format!("{base}/v1/producer/drain_status");
        loop {
            if std::time::Instant::now() >= deadline {
                bail!(
                    "timed out after {}s waiting for {base} to complete graceful drain exit",
                    args.timeout_secs
                );
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            match client.get(&poll_url).send().await {
                Ok(resp) if resp.status().is_success() => {
                    if let Ok(st) = resp.json::<ProducerDrainStatus>().await
                        && st.state == ProducerDrainState::Idle
                    {
                        bail!("graceful drain was canceled externally while waiting");
                    }
                }
                Ok(_) | Err(_) => {
                    if !args.json {
                        println!("DRAIN  target node {base} exited cleanly; safe to swap binary");
                    }
                    break;
                }
            }
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::resolve_run_options;

    /// In-memory log sink for subscriber tests.
    #[derive(Clone, Default)]
    struct CapturedLog(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for CapturedLog {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl CapturedLog {
        fn text(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
        }
    }

    #[test]
    fn run_accepts_genesis_block_log_path() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--genesis-block-log",
            "source/blocks.log",
        ])
        .unwrap();
        let Some(Commands::Run(run)) = cli.command else {
            panic!("expected run");
        };
        assert_eq!(
            run.genesis_block_log.as_deref(),
            Some(std::path::Path::new("source/blocks.log"))
        );
    }

    #[test]
    fn prr063_log_filter_defaults_to_info_and_rejects_invalid_directives() {
        let (filter, rejected) = log_filter_from_env(None);
        assert_eq!(filter.to_string(), DEFAULT_LOG_FILTER);
        assert!(rejected.is_none());

        let (filter, rejected) = log_filter_from_env(Some("  "));
        assert_eq!(filter.to_string(), DEFAULT_LOG_FILTER);
        assert!(rejected.is_none());

        let (filter, rejected) = log_filter_from_env(Some("warn,antelope_node=debug"));
        assert!(rejected.is_none());
        assert!(filter.to_string().contains("antelope_node=debug"));

        let (filter, rejected) = log_filter_from_env(Some("antelope_node=notalevel"));
        assert_eq!(filter.to_string(), DEFAULT_LOG_FILTER);
        assert!(rejected.expect("invalid directive").contains("notalevel"));
    }

    #[test]
    fn prr063_runtime_tracing_events_reach_the_operator_log() {
        // Before PRR-063 no subscriber was installed and these events were silently dropped.
        let sink = CapturedLog::default();
        let writer = sink.clone();
        let (filter, _) = log_filter_from_env(None);
        let subscriber = log_subscriber(filter, move || writer.clone(), false);
        tracing::subscriber::with_default(subscriber, || {
            tracing::error!(
                target: "antelope_node::node_runtime",
                "block log append failed at 42"
            );
            tracing::warn!(target: "antelope_node::block_log", "torn tail truncated");
            tracing::debug!(target: "antelope_node::node_runtime", "debug detail");
        });
        let text = sink.text();
        assert!(text.contains("ERROR"), "{text}");
        assert!(text.contains("block log append failed at 42"), "{text}");
        assert!(text.contains("torn tail truncated"), "{text}");
        assert!(
            !text.contains("debug detail"),
            "default filter is info: {text}"
        );
    }

    #[tokio::test]
    async fn prr057_blocks_repair_cli_backs_up_then_repairs() {
        use crate::block_log::BlockLog;

        // Both or neither directory flag is rejected.
        assert!(Cli::try_parse_from(["antelope-node", "blocks", "repair"]).is_err());
        assert!(
            Cli::try_parse_from([
                "antelope-node",
                "blocks",
                "repair",
                "--data-dir",
                "a",
                "--blocks-dir",
                "b",
            ])
            .is_err()
        );

        let tmp = tempfile::tempdir().expect("tempdir");
        let data_dir = tmp.path().join("node");
        let blocks_dir = data_dir.join("blocks");
        let id = |bn: u32| {
            let mut bytes = [0x42u8; 32];
            bytes[0..4].copy_from_slice(&bn.to_be_bytes());
            Checksum256::from_bytes(bytes)
        };
        {
            let mut log = BlockLog::open(&blocks_dir).expect("open NativeV1");
            for bn in 1..=5u32 {
                log.append_raw(bn, id(bn), &[bn as u8 | 0x80; 200])
                    .expect("append");
            }
        }
        // Damage block 3's payload (NativeV1 records: 16-byte header, then 44 + 200 + 4 bytes).
        let log_path = blocks_dir.join("blocks.log");
        let mut bytes = std::fs::read(&log_path).expect("read log");
        let rec3 = 16 + 2 * (44 + 200 + 4);
        bytes[rec3 + 100] ^= 0xFF;
        std::fs::write(&log_path, &bytes).expect("write damaged log");

        let backup_dir = tmp.path().join("blocks-backup");
        let cli = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repair",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--backup-dir",
            backup_dir.to_str().unwrap(),
            "--format",
            "native-v1",
            "--json",
        ])
        .expect("blocks repair CLI must parse");
        match cli.command {
            Some(Commands::Blocks(args)) => {
                if let BlocksCommands::Repair(repair) = &args.command {
                    let opts = repair.to_options().expect("repair options");
                    assert_eq!(opts.dir, blocks_dir);
                    assert_eq!(opts.format, BlockLogFormat::NativeV1);
                    assert_eq!(opts.backup_dir.as_deref(), Some(backup_dir.as_path()));
                } else {
                    panic!("expected blocks repair");
                }
                run_blocks_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("blocks repair");
            }
            _ => panic!("expected Blocks subcommand"),
        }

        assert_eq!(
            std::fs::read(backup_dir.join("blocks.log")).expect("backup copy"),
            bytes,
            "original (damaged) log preserved in the backup directory"
        );
        let log = BlockLog::open(&blocks_dir).expect("repaired log opens");
        assert_eq!(log.last_block_num(), Some(2));
        assert_eq!(
            log.get_raw_block_by_num(2).expect("read"),
            Some(vec![0x82u8; 200])
        );
    }

    #[tokio::test]
    async fn blocks_repair_cli_verifies_spec_and_chain_id_before_backup_or_truncation() {
        use crate::block_log::{BLOCK_IDENTITY_FILENAME, BlockLog, BlockLogConfig};

        let tmp = tempfile::tempdir().expect("tempdir");
        let blocks_dir = tmp.path().join("blocks");
        let spec_path = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../../specs/telos-testnet.toml");
        let registry = ProfileRegistry::builtin_spring_only();
        let (spec, resolved_profile) = registry
            .load_and_resolve_spec(&spec_path)
            .expect("load telos-testnet spec");
        let expected_id = resolved_profile.persisted_identity(spec.network.chain_id);
        let wrong_chain_id = Checksum256::from_bytes([0xEE; 32]);

        let id = |bn: u32| {
            let mut bytes = [0x51u8; 32];
            bytes[0..4].copy_from_slice(&bn.to_be_bytes());
            Checksum256::from_bytes(bytes)
        };
        {
            let mut log = BlockLog::open_with_config(
                &blocks_dir,
                BlockLogConfig::native_v1().with_expected_identity(expected_id.clone()),
            )
            .expect("open stamped NativeV1");
            for bn in 1..=5u32 {
                log.append_raw(bn, id(bn), &[bn as u8 | 0x80; 200])
                    .expect("append");
            }
        }
        // Corrupt record 3 deeply so repair would truncate back to block 2.
        let index = std::fs::read(blocks_dir.join("blocks.index")).expect("read index");
        let rec3 = u64::from_le_bytes(index[88..96].try_into().unwrap()) as usize;
        let log_path = blocks_dir.join("blocks.log");
        let mut damaged_bytes = std::fs::read(&log_path).expect("read log");
        damaged_bytes[rec3 + 120] ^= 0xFF;
        std::fs::write(&log_path, &damaged_bytes).expect("write damaged log");

        // 1. Conflicting `--spec` + `--chain-id` fails closed in `to_options()`.
        let conflict_backup = tmp.path().join("conflict-backup");
        let cli_conflict = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repair",
            "--blocks-dir",
            blocks_dir.to_str().unwrap(),
            "--backup-dir",
            conflict_backup.to_str().unwrap(),
            "--spec",
            spec_path.to_str().unwrap(),
            "--chain-id",
            &wrong_chain_id.to_string(),
        ])
        .expect("parse conflict CLI");
        let Some(Commands::Blocks(conflict_args)) = cli_conflict.command else {
            panic!("expected Blocks");
        };
        let conflict_err = run_blocks_cmd(conflict_args, &registry)
            .await
            .expect_err("conflicting --spec and --chain-id must fail closed");
        assert!(
            format!("{conflict_err:#}").contains("disagrees"),
            "unexpected conflict error: {conflict_err:#}"
        );
        assert!(!conflict_backup.exists());

        // 2. Wrong `--chain-id` refuses BEFORE creating backup dir or truncating `blocks.log`.
        let wrong_backup = tmp.path().join("wrong-chain-backup");
        let cli_wrong = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repair",
            "--blocks-dir",
            blocks_dir.to_str().unwrap(),
            "--backup-dir",
            wrong_backup.to_str().unwrap(),
            "--chain-id",
            &wrong_chain_id.to_string(),
        ])
        .expect("parse wrong chain-id CLI");
        let Some(Commands::Blocks(wrong_args)) = cli_wrong.command else {
            panic!("expected Blocks");
        };
        let wrong_err = run_blocks_cmd(wrong_args, &registry)
            .await
            .expect_err("wrong --chain-id must refuse blocks repair");
        assert!(
            format!("{wrong_err:#}").contains("identity mismatch")
                || format!("{wrong_err:#}").contains("chain_id"),
            "unexpected wrong chain-id error: {wrong_err:#}"
        );
        assert!(
            !wrong_backup.exists(),
            "refused blocks repair must not create backup_dir"
        );
        assert_eq!(
            std::fs::read(&log_path).expect("read untouched log"),
            damaged_bytes,
            "refused blocks repair must leave blocks.log untouched"
        );

        // 3. Matching `--spec` succeeds, backs up originals (including `block_identity.bin`),
        //    repairs to block 2, and preserves `block_identity.bin`.
        let ok_backup = tmp.path().join("ok-backup");
        let cli_ok = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repair",
            "--blocks-dir",
            blocks_dir.to_str().unwrap(),
            "--backup-dir",
            ok_backup.to_str().unwrap(),
            "--spec",
            spec_path.to_str().unwrap(),
            "--json",
        ])
        .expect("parse matching --spec CLI");
        let Some(Commands::Blocks(ok_args)) = cli_ok.command else {
            panic!("expected Blocks");
        };
        run_blocks_cmd(ok_args, &registry)
            .await
            .expect("matching --spec blocks repair must succeed");
        assert!(ok_backup.join(BLOCK_IDENTITY_FILENAME).is_file());
        assert_eq!(
            BlockLog::read_persisted_identity(&blocks_dir).expect("read identity after repair"),
            Some(expected_id)
        );
        let repaired = BlockLog::open(&blocks_dir).expect("reopen repaired log");
        assert_eq!(repaired.last_block_num(), Some(2));
    }

    #[test]
    fn ship_repair_cli_backs_up_then_repairs() {
        use crate::ship_server::ShipBlockRecord;
        use crate::ship_store::{
            SHIP_INDEX_FILENAME, SHIP_LOG_FILENAME, ShipDiskStore, ShipDiskStoreConfig,
        };

        // The SHiP directory is mandatory.
        assert!(Cli::try_parse_from(["antelope-node", "ship", "repair"]).is_err());

        let tmp = tempfile::tempdir().expect("tempdir");
        let ship_dir = tmp.path().join("ship");
        let id = |bn: u32| {
            let mut bytes = [0x24u8; 32];
            bytes[0..4].copy_from_slice(&bn.to_be_bytes());
            Checksum256::from_bytes(bytes)
        };
        {
            let mut store = ShipDiskStore::open_with_config(
                &ship_dir,
                ShipDiskStoreConfig {
                    retain_blocks: None,
                    sync_on_append: false,
                },
            )
            .expect("open NativeV1");
            for bn in 1..=5u32 {
                store
                    .append(&ShipBlockRecord {
                        block_num: bn,
                        block_id: id(bn),
                        prev_block_id: (bn > 1).then(|| id(bn - 1)),
                        raw_block: Some(vec![bn as u8 | 0x80; 300]),
                        traces: None,
                        deltas: None,
                        finality_data: None,
                    })
                    .expect("append");
            }
            store.sync_all().expect("sync");
        }
        // Damage record 3 (third 80-byte index entry holds its log offset).
        let index = std::fs::read(ship_dir.join(SHIP_INDEX_FILENAME)).expect("read index");
        let rec3 = u64::from_le_bytes(index[160..168].try_into().unwrap()) as usize;
        let log_path = ship_dir.join(SHIP_LOG_FILENAME);
        let mut bytes = std::fs::read(&log_path).expect("read log");
        bytes[rec3 + 130] ^= 0xFF;
        std::fs::write(&log_path, &bytes).expect("write damaged log");

        let backup_dir = tmp.path().join("ship-backup");
        let cli = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repair",
            "--ship-dir",
            ship_dir.to_str().unwrap(),
            "--backup-dir",
            backup_dir.to_str().unwrap(),
            "--format",
            "native-v1",
            "--json",
        ])
        .expect("ship repair CLI must parse");
        match cli.command {
            Some(Commands::Ship(args)) => {
                let ShipCommands::Repair(repair) = &args.command else {
                    panic!("expected ship repair");
                };
                let opts = repair.to_options();
                assert_eq!(opts.dir, ship_dir);
                assert_eq!(opts.format, ShipStorageFormat::NativeV1);
                assert_eq!(opts.backup_dir.as_deref(), Some(backup_dir.as_path()));
                assert_eq!(opts.stride, DEFAULT_STORAGE_STRIDE);
                run_ship_repair_cmd(repair).expect("ship repair");
            }
            _ => panic!("expected Ship subcommand"),
        }

        assert_eq!(
            std::fs::read(backup_dir.join(SHIP_LOG_FILENAME)).expect("backup copy"),
            bytes,
            "original (damaged) log preserved in the backup directory"
        );
        let store = ShipDiskStore::open(&ship_dir).expect("repaired store opens");
        assert_eq!(store.last_block_num(), Some(2));
        assert_eq!(store.stats().truncated_tail_bytes, 0);
        assert_eq!(
            store.get_block(2).expect("read").and_then(|r| r.raw_block),
            Some(vec![0x82u8; 300])
        );
    }

    #[test]
    fn parses_cli_flags_without_hardcoded_defaults() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "--chain-spec",
            "specs/vaulta.toml",
            "--snapshot",
            "bootstrap.bin",
            "--data-dir",
            "node-data",
            "--mode",
            "replay",
            "--validate-only",
        ])
        .expect("valid CLI flags");

        assert!(cli.command.is_none());
        assert_eq!(cli.chain_spec, Some(PathBuf::from("specs/vaulta.toml")));
        assert_eq!(cli.snapshot, Some(PathBuf::from("bootstrap.bin")));
        assert_eq!(cli.data_dir, Some(PathBuf::from("node-data")));
        assert_eq!(cli.mode, NodeMode::Replay);
        assert!(cli.validate_only);
    }

    #[test]
    fn ship_backfill_streams_match_run_flags() {
        let parse = |flags: &[&str]| {
            let cli = Cli::try_parse_from(
                [
                    "antelope-node",
                    "ship",
                    "backfill",
                    "--chain-spec",
                    "chain.toml",
                    "--genesis-json",
                    "genesis.json",
                    "--blocks-dir",
                    "blocks",
                    "--ship-dir",
                    "out",
                    "--stop-block",
                    "1000000",
                ]
                .into_iter()
                .chain(flags.iter().copied()),
            )
            .unwrap();
            let Some(Commands::Ship(ShipArgs {
                command: ShipCommands::Backfill(args),
            })) = cli.command
            else {
                panic!("expected ship backfill");
            };
            args.streams()
        };
        assert_eq!(parse(&[]), ShipStreamMask::ALL);
        assert_eq!(
            parse(&["--no-ship-trace-history"]),
            ShipStreamMask::from_flags(true, false, true, true)
        );
        assert_eq!(
            parse(&[
                "--no-ship-chain-state-history",
                "--finality-data-history=false"
            ]),
            ShipStreamMask::from_flags(true, true, false, false)
        );
    }

    #[test]
    fn parses_ship_diff_subcommand_flags() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "diff",
            "--spring",
            "ws://192.0.2.10:8080",
            "--rust",
            "ws://198.51.100.20:18080",
            "--start",
            "1000",
            "--count",
            "500",
            "--irreversible-only",
            "--fetch-traces=false",
            "--fetch-block",
            "--max-in-flight",
            "8",
            "--fail-fast",
            "--timeout-secs",
            "7",
            "--json-out",
            "-",
        ])
        .expect("valid ship diff flags");
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Diff(args),
        })) = cli.command
        else {
            panic!("expected ship diff subcommand");
        };
        assert_eq!(args.spring, "ws://192.0.2.10:8080");
        assert_eq!(args.rust, "ws://198.51.100.20:18080");
        assert_eq!(args.json_out, Some(PathBuf::from("-")));
        let cfg = args.to_config();
        assert_eq!(cfg.start, Some(1000));
        assert_eq!(cfg.count, Some(500));
        assert_eq!(cfg.end, None);
        assert!(cfg.irreversible_only);
        assert!(cfg.fetch_block);
        assert!(!cfg.fetch_traces);
        assert!(cfg.fetch_deltas);
        assert!(cfg.fetch_finality_data);
        assert!(!cfg.no_finality);
        assert_eq!(cfg.max_in_flight, 8);
        assert!(cfg.fail_fast);
        assert_eq!(cfg.timeout, Duration::from_secs(7));

        // Defaults + `--end`/`--count` conflict.
        let defaults = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "diff",
            "--spring",
            "ws://127.0.0.1:8080",
            "--rust",
            "ws://127.0.0.1:18080",
            "--no-finality",
        ])
        .expect("defaults");
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Diff(args),
        })) = defaults.command
        else {
            panic!("expected ship diff subcommand");
        };
        let cfg = args.to_config();
        assert!(cfg.fetch_block && cfg.fetch_traces && cfg.fetch_deltas);
        assert!(cfg.no_finality);
        assert!(!cfg.fail_fast && !cfg.irreversible_only);
        assert_eq!(cfg.max_in_flight, DEFAULT_SHIP_DIFF_MAX_IN_FLIGHT);
        assert!(args.json_out.is_none());

        assert!(
            Cli::try_parse_from([
                "antelope-node",
                "ship",
                "diff",
                "--spring",
                "ws://127.0.0.1:8080",
                "--rust",
                "ws://127.0.0.1:18080",
                "--end",
                "10",
                "--count",
                "5",
            ])
            .is_err()
        );
    }

    #[test]
    fn parses_light_client_subcommand_flags() {
        let sha_hex = "a".repeat(64);
        let cli = Cli::try_parse_from([
            "antelope-node",
            "light-client",
            "--chain-spec",
            "specs/vaulta.toml",
            "--snapshot",
            "snap.bin.zst",
            "--snapshot-sha256",
            &sha_hex,
            "--allow-insecure-http",
            "--peer",
            "peer.example.org:9876",
            "--max-blocks",
            "50",
            "--safety-file",
            "safety.dat",
            "--json-report",
            "report.json",
        ])
        .expect("valid light-client flags");

        match cli.command {
            Some(Commands::LightClient(args)) => {
                assert_eq!(args.chain_spec, PathBuf::from("specs/vaulta.toml"));
                assert_eq!(args.snapshot, Some(PathBuf::from("snap.bin.zst")));
                assert_eq!(args.snapshot_sha256.as_deref(), Some(sha_hex.as_str()));
                assert!(args.allow_insecure_http);
                assert_eq!(args.peer.as_deref(), Some("peer.example.org:9876"));
                assert_eq!(args.max_blocks, Some(50));
                assert_eq!(args.safety_file, Some(PathBuf::from("safety.dat")));
                assert_eq!(args.json_report, Some(PathBuf::from("report.json")));
            }
            _ => panic!("expected LightClient subcommand"),
        }
    }

    #[test]
    fn parses_replay_subcommand_flags() {
        let sha_hex = "b".repeat(64);
        let cli = Cli::try_parse_from([
            "antelope-node",
            "replay",
            "--spec",
            "specs/telos.toml",
            "--snapshot",
            "snap.bin.gz",
            "--snapshot-sha256",
            &sha_hex,
            "--backend",
            "redb",
            "--redb-path",
            "state.redb",
            "--blocks-file",
            "blocks.json",
            "--max-blocks",
            "10",
            "--end-block",
            "458494130",
            "--export-snapshot",
            "out.bin",
            "--compare-snapshot",
            "expected.bin",
            "--strict-code-meta",
            "--deltas-out",
            "deltas.ndjson",
            "--tx-access-log",
            "tx_access.ndjson",
            "--mldsa-shadow-capture",
            "mldsa_capture.jsonl",
            "--verify-ship-deltas",
            "expected_deltas.ndjson",
            "--json-report",
            "replay_report.json",
        ])
        .expect("valid replay flags");

        match cli.command {
            Some(Commands::Replay(args)) => {
                assert_eq!(args.spec, PathBuf::from("specs/telos.toml"));
                assert_eq!(args.snapshot, "snap.bin.gz");
                assert_eq!(args.snapshot_sha256.as_deref(), Some(sha_hex.as_str()));
                assert_eq!(args.backend, ReplayBackendArg::Redb);
                assert_eq!(args.redb_path, Some(PathBuf::from("state.redb")));
                assert_eq!(args.blocks_file, Some(PathBuf::from("blocks.json")));
                assert_eq!(args.max_blocks, Some(10));
                assert_eq!(args.end_block, Some(458_494_130));
                assert_eq!(args.export_snapshot, Some(PathBuf::from("out.bin")));
                assert_eq!(args.compare_snapshot, Some(PathBuf::from("expected.bin")));
                assert!(args.strict_code_meta);
                assert_eq!(args.deltas_out, Some(PathBuf::from("deltas.ndjson")));
                assert_eq!(args.tx_access_log, Some(PathBuf::from("tx_access.ndjson")));
                assert_eq!(
                    args.mldsa_shadow_capture,
                    Some(PathBuf::from("mldsa_capture.jsonl"))
                );
                assert_eq!(
                    args.verify_ship_deltas,
                    Some(PathBuf::from("expected_deltas.ndjson"))
                );
                assert_eq!(args.json_report, Some(PathBuf::from("replay_report.json")));
            }
            _ => panic!("expected Replay subcommand"),
        }

        let mdbx_cli = Cli::try_parse_from([
            "antelope-node",
            "replay",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--backend",
            "mdbx",
            "--mdbx-path",
            "state.mdbx",
            "--engine",
            "winch",
            "--max-blocks",
            "2050",
        ])
        .expect("valid replay mdbx flags");
        match mdbx_cli.command {
            Some(Commands::Replay(args)) => {
                assert_eq!(args.backend, ReplayBackendArg::Mdbx);
                assert_eq!(args.mdbx_path, Some(PathBuf::from("state.mdbx")));
                assert_eq!(args.engine, ReplayEngineArg::Winch);
                assert_eq!(args.max_blocks, Some(2050));
            }
            _ => panic!("expected Replay subcommand"),
        }

        for (raw, expected) in [
            ("wasmi", ReplayEngineArg::Wasmi),
            ("winch", ReplayEngineArg::Winch),
            ("cranelift", ReplayEngineArg::Cranelift),
            ("tiered", ReplayEngineArg::Tiered),
            ("lockstep", ReplayEngineArg::Lockstep),
        ] {
            let cli = Cli::try_parse_from([
                "antelope-node",
                "replay",
                "--spec",
                "specs/telos-testnet.toml",
                "--snapshot",
                "snap.bin.zst",
                "--engine",
                raw,
            ])
            .expect("valid replay engine flag");
            match cli.command {
                Some(Commands::Replay(args)) => assert_eq!(args.engine, expected),
                _ => panic!("expected Replay subcommand"),
            }
        }
    }

    #[test]
    fn validates_public_vaulta_and_alcor_specs() {
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root");

        for rel in ["specs/vaulta.toml", "specs/alcor-testnet.toml"] {
            let spec_path = workspace_root.join(rel);
            let cli = Cli {
                command: None,
                chain_spec: Some(spec_path),
                snapshot: None,
                data_dir: Some(PathBuf::from("unused-validate-only")),
                mode: NodeMode::LightClient,
                validate_only: true,
            };
            run_scaffold(cli, &ProfileRegistry::builtin_spring_only())
                .expect("spec should validate cleanly");
        }
    }

    #[test]
    fn prr012_prr044_parses_account_query_and_trx_time_flags() {
        let parse = |extra: &[&str]| {
            let mut argv = vec!["antelope-node", "run", "--spec", "specs/telos-testnet.toml"];
            argv.extend_from_slice(extra);
            match Cli::try_parse_from(argv).map(|cli| cli.command) {
                Ok(Some(Commands::Run(args))) => Ok(args),
                Ok(_) => panic!("expected Run subcommand"),
                Err(e) => Err(e),
            }
        };

        let none = parse(&[]).expect("no flags");
        assert_eq!(none.enable_account_queries, None);
        assert_eq!(none.max_transaction_time_ms, None);
        assert_eq!(none.abi_serializer_max_time_ms, None);
        // PRR-045: Spring `abi-serializer-max-time-ms`.
        let abi = parse(&["--abi-serializer-max-time-ms", "40"]).expect("abi time flag");
        assert_eq!(abi.abi_serializer_max_time_ms, Some(40));
        assert_eq!(none.read_only_threads, None);
        // PRR-045: Spring `http-max-response-time-ms` (-1 = unlimited) and the scan cap.
        assert_eq!(none.http_max_response_time_ms, None);
        assert_eq!(none.http_max_scanned_rows, None);
        let http = parse(&[
            "--http-max-response-time-ms",
            "-1",
            "--http-max-scanned-rows",
            "250",
        ])
        .expect("http limit flags");
        assert_eq!(http.http_max_response_time_ms, Some(-1));
        assert_eq!(http.http_max_scanned_rows, Some(250));
        // PRR-045 phase 2: the finalized read view.
        assert_eq!(none.http_read_mode, None);
        let mode = parse(&["--http-read-mode", "irreversible"]).expect("read mode flag");
        assert_eq!(
            mode.http_read_mode,
            Some(crate::read_view::HttpReadMode::Irreversible)
        );
        let spec_mode = parse(&["--http-read-mode", "speculative"]).expect("speculative read mode");
        assert_eq!(
            spec_mode.http_read_mode,
            Some(crate::read_view::HttpReadMode::Speculative)
        );
        assert_eq!(none.producer_speculative_pending_writes, None);
        let prod_spec_on =
            parse(&["--producer-speculative-pending-writes"]).expect("bare producer spec flag");
        assert_eq!(prod_spec_on.producer_speculative_pending_writes, Some(true));
        let prod_spec_off = parse(&["--producer-speculative-pending-writes=false"])
            .expect("explicit false producer spec flag");
        assert_eq!(
            prod_spec_off.producer_speculative_pending_writes,
            Some(false)
        );
        assert!(parse(&["--http-read-mode", "unknown"]).is_err());

        assert_eq!(none.light_proof_cache_blocks, None);
        let cache_flag =
            parse(&["--light-proof-cache-blocks", "24000"]).expect("light proof cache flag");
        assert_eq!(cache_flag.light_proof_cache_blocks, Some(24_000));

        assert_eq!(none.transaction_retry_max_storage_size_gb, None);
        assert_eq!(none.transaction_retry_interval_sec, None);
        assert_eq!(none.transaction_retry_max_expiration_sec, None);
        assert_eq!(none.transaction_retry_included_stall_timeout_sec, None);
        assert_eq!(none.transaction_retry_max_waiters, None);
        assert_eq!(none.transaction_retry_max_waiters_per_ip, None);
        let retry_flags = parse(&[
            "--transaction-retry-max-storage-size-gb",
            "2",
            "--transaction-retry-interval-sec",
            "25",
            "--transaction-retry-max-expiration-sec",
            "180",
            "--transaction-retry-included-stall-timeout-sec",
            "420",
            "--transaction-retry-max-waiters",
            "2048",
            "--transaction-retry-max-waiters-per-ip",
            "32",
        ])
        .expect("transaction retry flags");
        assert_eq!(retry_flags.transaction_retry_max_storage_size_gb, Some(2));
        assert_eq!(retry_flags.transaction_retry_interval_sec, Some(25));
        assert_eq!(retry_flags.transaction_retry_max_expiration_sec, Some(180));
        assert_eq!(
            retry_flags.transaction_retry_included_stall_timeout_sec,
            Some(420)
        );
        assert_eq!(retry_flags.transaction_retry_max_waiters, Some(2_048));
        assert_eq!(retry_flags.transaction_retry_max_waiters_per_ip, Some(32));

        // Bare flag means true, even when followed by another flag.
        let bare = parse(&["--enable-account-queries", "--max-transaction-time", "-1"])
            .expect("bare flag and negative ms");
        assert_eq!(bare.enable_account_queries, Some(true));
        assert_eq!(bare.max_transaction_time_ms, Some(-1));

        let off = parse(&[
            "--enable-account-queries=false",
            "--max-transaction-time=-5",
        ])
        .expect("explicit false and negative ms with equals");
        assert_eq!(off.enable_account_queries, Some(false));
        assert_eq!(off.max_transaction_time_ms, Some(-5));
        // `require_equals`: a detached value is not consumed by the flag.
        assert!(parse(&["--enable-account-queries", "false"]).is_err());

        let ro = parse(&[
            "--read-only-threads",
            "0",
            "--read-only-write-window-time-us",
            "150000",
            "--read-only-read-window-time-us",
            "45000",
        ])
        .expect("read-only flags");
        assert_eq!(ro.read_only_threads, Some(0));
        assert_eq!(ro.read_only_write_window_time_us, Some(150_000));
        assert_eq!(ro.read_only_read_window_time_us, Some(45_000));
        assert!(parse(&["--read-only-threads", "-1"]).is_err());
    }

    #[test]
    fn parses_run_and_shadow_subcommand_flags() {
        let run_cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--backend",
            "mdbx",
            "--engine",
            "winch",
            "--data-dir",
            "node-dir",
            "--p2p-listen",
            "127.0.0.1:9876",
            "--p2p-peer",
            "peer.example.org:9876",
            "--http-listen",
            "127.0.0.1:8888",
            "--ship-listen",
            "127.0.0.1:8080",
            "--snapshot-dir",
            "snaps",
            "--snapshot-interval-blocks",
            "500",
            "--p2p-keepalive-interval-ms",
            "30000",
            "--p2p-max-messages-per-sec-per-peer",
            "5000",
            "--vote-threads",
            "2",
        ])
        .expect("valid run flags");
        match run_cli.command {
            Some(Commands::Run(args)) => {
                let (_, resolved) = (*args).resolve().expect("run flags should resolve");
                assert_eq!(resolved.p2p_keepalive_interval_ms, 30_000);
                assert_eq!(resolved.p2p_max_messages_per_sec_per_peer, 5_000);
                assert_eq!(resolved.vote_threads, 2);
                assert_eq!(resolved.backend, ConfigBackend::Mdbx);
                assert_eq!(resolved.engine, ConfigEngine::Winch);
                assert_eq!(resolved.p2p_listen, Some("127.0.0.1:9876".parse().unwrap()));
                assert_eq!(resolved.p2p_peers, vec!["peer.example.org:9876"]);
                assert_eq!(
                    resolved.http_listen,
                    Some("127.0.0.1:8888".parse().unwrap())
                );
                assert_eq!(
                    resolved.ship_listen,
                    Some("127.0.0.1:8080".parse().unwrap())
                );
                assert_eq!(resolved.snapshot_dir, Some(PathBuf::from("snaps")));
                assert_eq!(resolved.snapshot_interval_blocks, Some(500));
                assert!(!resolved.enable_admin_snapshot_api);
                assert!(!resolved.enable_producer_api);
                assert!(!resolved.allow_non_durable_safety_store);
                assert!(!resolved.start_paused);
                assert!(resolved.producer_names.is_empty());
            }
            _ => panic!("expected Run subcommand"),
        }

        let prod_run_cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--producer-name",
            "proda",
            "--producer-name",
            "prodb",
            "--signature-provider-file",
            "keys.txt",
            "--safety-file",
            "safety.dat",
            "--allow-non-durable-safety-store",
            "--enable-producer-api",
            "--start-paused",
            "--max-mempool-trxs",
            "2048",
            "--cpu-effort-percent",
            "75",
            "--produce-block-offset-ms",
            "300",
            "--production-pause-vote-timeout-ms",
            "0",
        ])
        .expect("valid producer run flags");
        match prod_run_cli.command {
            Some(Commands::Run(args)) => {
                let (_, resolved) = (*args)
                    .resolve()
                    .expect("producer run flags should resolve");
                assert_eq!(resolved.producer_names, vec!["proda", "prodb"]);
                assert_eq!(
                    resolved.signature_provider_file,
                    Some(PathBuf::from("keys.txt"))
                );
                assert_eq!(resolved.safety_file, Some(PathBuf::from("safety.dat")));
                assert!(resolved.allow_non_durable_safety_store);
                assert!(resolved.enable_producer_api);
                assert!(resolved.start_paused);
                assert_eq!(resolved.max_mempool_trxs, 2048);
                assert_eq!(resolved.cpu_effort_percent, 75);
                assert_eq!(resolved.produce_block_offset_ms, 300);
                assert_eq!(resolved.production_pause_vote_timeout_ms, 0);
            }
            _ => panic!("expected Run subcommand"),
        }

        let shadow_cli = Cli::try_parse_from([
            "antelope-node",
            "shadow",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--backend",
            "mdbx",
            "--mdbx-path",
            "mdbx-dir",
            "--engine",
            "winch",
            "--p2p-peer",
            "peer.example.org:9876",
            "--reference-rpc",
            "https://rpc.example.org",
            "--max-blocks",
            "550",
            "--check-every",
            "50",
            "--check-account",
            "eosio.token",
            "--check-table",
            "eosio.token:eosio.token:accounts:10",
            "--export-snapshot",
            "post.bin",
            "--json-report",
            "shadow.json",
        ])
        .expect("valid shadow flags");
        match shadow_cli.command {
            Some(Commands::Shadow(args)) => {
                assert_eq!(args.backend, ReplayBackendArg::Mdbx);
                assert_eq!(args.engine, ReplayEngineArg::Winch);
                assert_eq!(args.p2p_peer, "peer.example.org:9876");
                assert_eq!(args.reference_rpc, "https://rpc.example.org");
                assert_eq!(args.max_blocks, Some(550));
                assert_eq!(args.check_every, 50);
                assert_eq!(args.check_accounts, vec!["eosio.token"]);
                assert_eq!(
                    args.check_tables,
                    vec!["eosio.token:eosio.token:accounts:10"]
                );
                assert_eq!(args.export_snapshot, Some(PathBuf::from("post.bin")));
                assert_eq!(args.json_report, Some(PathBuf::from("shadow.json")));
            }
            _ => panic!("expected Shadow subcommand"),
        }

        // Verify `--engine tiered` parses cleanly across `run` and `shadow` as well.
        let tiered_run = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/telos-testnet.toml",
            "--engine",
            "tiered",
        ])
        .expect("valid run --engine tiered");
        match tiered_run.command {
            Some(Commands::Run(args)) => {
                let (_, resolved) = (*args).resolve().expect("tiered run resolves");
                assert_eq!(resolved.engine, ConfigEngine::Tiered);
                assert_eq!(ExecutionTier::from(resolved.engine), ExecutionTier::Tiered);
            }
            _ => panic!("expected Run subcommand"),
        }

        let tiered_shadow = Cli::try_parse_from([
            "antelope-node",
            "shadow",
            "--spec",
            "specs/telos-testnet.toml",
            "--snapshot",
            "snap.bin.zst",
            "--engine",
            "tiered",
            "--p2p-peer",
            "peer.example.org:9876",
            "--reference-rpc",
            "https://rpc.example.org",
        ])
        .expect("valid shadow --engine tiered");
        match tiered_shadow.command {
            Some(Commands::Shadow(args)) => {
                assert_eq!(args.engine, ReplayEngineArg::Tiered);
                assert_eq!(ExecutionTier::from(args.engine), ExecutionTier::Tiered);
            }
            _ => panic!("expected Shadow subcommand"),
        }
    }

    #[test]
    fn parses_run_config_file_with_cli_overrides_and_validates_example() {
        let dir = tempfile::tempdir().expect("tempdir");
        let cfg_path = dir.path().join("node.toml");
        std::fs::write(
            &cfg_path,
            r#"
[chain]
spec = "specs/alcor-testnet.toml"
snapshot = "data/snap.bin"

[node]
data_dir = "data/custom"
backend = "redb"
engine = "wasmi"
timeout_secs = 20

[p2p]
listen = "127.0.0.1:19876"
peers = [
    "peer1.example.org:9876",
    "peer2.example.org:9876",
]

[http]
listen = "127.0.0.1:18888"
enable_producer_api = true

[ship]
listen = "127.0.0.1:18080"
finality_data_history = false
"#,
        )
        .expect("write config");

        // 1. Config-only invocation requires zero extra CLI flags.
        let cfg_str = cfg_path.to_str().expect("utf8 path");
        let cli_only_cfg = Cli::try_parse_from(["antelope-node", "run", "--config", cfg_str])
            .expect("config-only run CLI should parse");
        match cli_only_cfg.command {
            Some(Commands::Run(args)) => {
                let (loaded_path, resolved) = (*args).resolve().expect("config resolves cleanly");
                assert_eq!(loaded_path, Some(cfg_path.clone()));
                assert_eq!(resolved.spec, PathBuf::from("specs/alcor-testnet.toml"));
                assert_eq!(resolved.snapshot.as_deref(), Some("data/snap.bin"));
                assert!(!resolved.reset_from_snapshot);
                assert_eq!(resolved.data_dir, PathBuf::from("data/custom"));
                assert_eq!(resolved.backend, ConfigBackend::Redb);
                assert_eq!(resolved.engine, ConfigEngine::Wasmi);
                assert_eq!(resolved.timeout_secs, 20);
                assert_eq!(
                    resolved.p2p_peers,
                    vec!["peer1.example.org:9876", "peer2.example.org:9876"]
                );
                assert!(resolved.enable_producer_api);
                assert!(!resolved.finality_data_history);
            }
            _ => panic!("expected Run subcommand"),
        }

        // 2. Explicit CLI flags override scalars (including bool=false) and append deduped peers.
        let cli_override = Cli::try_parse_from([
            "antelope-node",
            "run",
            "-c",
            cfg_str,
            "--backend",
            "mdbx",
            "--engine",
            "winch",
            "--p2p-peer",
            "peer2.example.org:9876",
            "--p2p-peer",
            "peer3.example.org:9876",
            "--enable-producer-api=false",
            "--finality-data-history=true",
        ])
        .expect("config + override CLI should parse");
        match cli_override.command {
            Some(Commands::Run(args)) => {
                let (_, resolved) = (*args).resolve().expect("override resolves cleanly");
                assert_eq!(resolved.backend, ConfigBackend::Mdbx);
                assert_eq!(resolved.engine, ConfigEngine::Winch);
                assert_eq!(
                    resolved.p2p_peers,
                    vec![
                        "peer1.example.org:9876",
                        "peer2.example.org:9876",
                        "peer3.example.org:9876",
                    ]
                );
                assert!(!resolved.enable_producer_api);
                assert!(resolved.finality_data_history);
            }
            _ => panic!("expected Run subcommand"),
        }

        // 3. Validate the checked-in docs/examples/node-config.example.toml template.
        let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let workspace_root = manifest_dir
            .parent()
            .and_then(|p| p.parent())
            .and_then(|p| p.parent())
            .expect("workspace root");
        let example_path = workspace_root.join("docs/examples/node-config.example.toml");
        let example = NodeConfigFile::from_toml_file(&example_path)
            .expect("checked-in example node config must parse cleanly");
        let resolved_example = resolve_run_options(Some(example), RunCliOverrides::default())
            .expect("checked-in example node config must resolve cleanly");
        assert_eq!(resolved_example.p2p_peers.len(), 2);
        assert_eq!(resolved_example.backend, ConfigBackend::Mdbx);
        assert_eq!(resolved_example.engine, ConfigEngine::Tiered);
    }

    #[test]
    fn parses_deep_api_wormdb_and_state_commitment_cli_flags() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/alcor-testnet.toml",
            "--deep-api-listen",
            "127.0.0.1:9091",
            "--wormdb-endpoint",
            "127.0.0.1:6389",
            "--state-commitment-hook",
        ])
        .expect("P4 CLI flags must parse");

        match cli.command {
            Some(Commands::Run(args)) => {
                let (_, resolved) = (*args).resolve().expect("P4 CLI options resolve");
                assert_eq!(
                    resolved.deep_api.as_ref().unwrap().server.listen_addr,
                    "127.0.0.1:9091".parse().unwrap()
                );
                assert_eq!(resolved.wormdb.as_ref().unwrap().endpoint, "127.0.0.1:6389");
                assert!(resolved.state_commitment_hook);
            }
            _ => panic!("expected Run subcommand"),
        }
    }

    #[test]
    fn parses_ship_retain_blocks_cli_flag_variants() {
        for (raw, expected) in [
            ("unlimited", 0usize),
            ("all", 0usize),
            ("-1", 0usize),
            ("0", 0usize),
            ("50000", 50_000usize),
        ] {
            let cli = Cli::try_parse_from([
                "antelope-node",
                "run",
                "--spec",
                "specs/alcor-testnet.toml",
                "--ship-dir",
                "data/ship",
                "--ship-retain-blocks",
                raw,
            ])
            .unwrap_or_else(|e| panic!("expected --ship-retain-blocks {raw} to parse: {e}"));
            match cli.command {
                Some(Commands::Run(args)) => {
                    let (_, resolved) = (*args).resolve().expect("resolves cleanly");
                    assert_eq!(resolved.ship_retain_blocks, expected);
                }
                _ => panic!("expected Run subcommand"),
            }
        }

        for bad in ["forever", "-2", ""] {
            assert!(
                Cli::try_parse_from([
                    "antelope-node",
                    "run",
                    "--spec",
                    "specs/alcor-testnet.toml",
                    "--ship-retain-blocks",
                    bad,
                ])
                .is_err(),
                "expected --ship-retain-blocks {bad} to be rejected"
            );
        }
    }

    #[tokio::test]
    async fn parses_run_storage_flags_and_executes_blocks_and_ship_repack_cli() {
        use crate::block_log::{BlockLog, BlockLogFormat};
        use crate::ship_server::{BlockPosition, ShipBlockRecord};
        use crate::ship_store::{ShipDiskStore, ShipStorageFormat};
        use antelope_primitives::{
            BlockHeader, BlockSlot, FcEncode, SignedBlock, SignedBlockHeader,
        };

        // 1. Parse all new `run` `[blocks]` and `[ship]` CLI flags and verify resolution.
        let run_cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/alcor-testnet.toml",
            "--blocks-dir",
            "sas/blocks",
            "--blocks-format",
            "hybrid",
            "--blocks-stride",
            "500000",
            "--blocks-max-retained-files",
            "10",
            "--blocks-archive-dir",
            "cold/blocks",
            "--blocks-spring-dir",
            "legacy/blocks",
            "--ship-dir",
            "data/ship",
            "--ship-format",
            "hybrid",
            "--ship-stride",
            "250000",
            "--ship-max-retained-files",
            "6",
            "--ship-archive-dir",
            "cold/ship",
            "--ship-zlib-level",
            "4",
            "--ship-spring-dir",
            "legacy/state-history",
            "--no-ship-trace-history",
            "--no-ship-chain-state-history",
            "--ship-initial-state",
            "NONE",
            "--trace-history-debug-mode",
        ])
        .expect("all storage run flags must parse");
        match run_cli.command {
            Some(Commands::Run(args)) => {
                let (_, resolved) = (*args).resolve().expect("storage run flags resolve");
                assert_eq!(resolved.blocks_dir, Some(PathBuf::from("sas/blocks")));
                assert_eq!(resolved.blocks_format, ConfigStorageFormat::Hybrid);
                assert_eq!(resolved.blocks_stride, 500_000);
                assert_eq!(resolved.blocks_max_retained_files, Some(10));
                assert_eq!(
                    resolved.blocks_archive_dir,
                    Some(PathBuf::from("cold/blocks"))
                );
                assert_eq!(
                    resolved.blocks_spring_dir,
                    Some(PathBuf::from("legacy/blocks"))
                );
                assert_eq!(resolved.ship_format, ConfigStorageFormat::Hybrid);
                assert_eq!(resolved.ship_stride, 250_000);
                assert_eq!(resolved.ship_max_retained_files, Some(6));
                assert_eq!(resolved.ship_archive_dir, Some(PathBuf::from("cold/ship")));
                assert_eq!(resolved.ship_zlib_level, 4);
                assert_eq!(
                    resolved.ship_spring_dir,
                    Some(PathBuf::from("legacy/state-history"))
                );
                assert!(!resolved.ship_trace_history);
                assert!(!resolved.ship_chain_state_history);

                let sc = resolved.storage_config();
                assert_eq!(sc.blocks_dir, Some(PathBuf::from("sas/blocks")));
                assert_eq!(sc.blocks_format, BlockLogFormat::Hybrid);
                assert_eq!(sc.ship_format, ShipStorageFormat::Hybrid);
                assert!(!sc.ship_trace_history);
                assert!(!sc.ship_chain_state_history);
                assert!(resolved.ship_trace_history_debug_mode);
                assert!(sc.ship_trace_history_debug_mode);
                assert_eq!(
                    resolved.ship_initial_state,
                    crate::config::ShipInitialStateMode::None
                );
                assert_eq!(
                    sc.ship_initial_state,
                    crate::config::ShipInitialStateMode::None
                );
            }
            _ => panic!("expected Run subcommand"),
        }

        // 2. Parse & execute `antelope-node blocks repack` end-to-end (`NativeV1 -> NativeV2 -> Spring`).
        let tmp = tempfile::tempdir().expect("tempdir");
        let blk_v1 = tmp.path().join("blocks-v1");
        let blk_v2 = tmp.path().join("blocks-v2");
        let blk_spring = tmp.path().join("blocks-spring");
        let chain_id = Checksum256::from_bytes([0x5Au8; 32]);
        let chain_id_hex = chain_id.to_string();

        {
            let mut log = BlockLog::open(&blk_v1).expect("open NativeV1 blocks");
            let mut prev = {
                let mut bytes = [0x11u8; 32];
                bytes[0..4].copy_from_slice(&99u32.to_be_bytes());
                Checksum256::from_bytes(bytes)
            };
            for bn in 100u32..=109 {
                let mut sb = SignedBlock {
                    signed_header: SignedBlockHeader {
                        header: BlockHeader {
                            timestamp: BlockSlot::new(1000 + bn),
                            producer: Name::from_str("proda").unwrap(),
                            confirmed: 0,
                            previous: prev,
                            transaction_mroot: Checksum256::ZERO,
                            action_mroot: Checksum256::ZERO,
                            schedule_version: 1,
                            new_producers: None,
                            header_extensions: Vec::new(),
                        },
                        producer_signature: antelope_primitives::WireSignature::K1([0u8; 65]),
                    },
                    transactions: Vec::new(),
                    block_extensions: Vec::new(),
                };
                sb.signed_header.header.confirmed = (bn - 100) as u16;
                let raw = sb.to_fc_bytes().expect("encode block");
                let id = sb.block_id().expect("block id");
                log.append_raw(bn, id, &raw).expect("append block");
                prev = id;
            }
        }

        let blk_cli_v2 = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            blk_v1.to_str().unwrap(),
            "--dst",
            blk_v2.to_str().unwrap(),
            "--to",
            "native-v2",
            "--from",
            "native-v1",
            "--from-block",
            "100",
            "--to-block",
            "109",
            "--stride",
            "0",
            "--verify",
        ])
        .expect("blocks repack v1->v2 CLI must parse");
        match blk_cli_v2.command {
            Some(Commands::Blocks(args)) => {
                run_blocks_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("blocks repack v1->v2")
            }
            _ => panic!("expected Blocks subcommand"),
        }
        assert_eq!(
            BlockLog::open(&blk_v2).expect("reopen v2").format(),
            BlockLogFormat::NativeV2
        );

        let blk_cli_spring = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            blk_v2.to_str().unwrap(),
            "--dst",
            blk_spring.to_str().unwrap(),
            "--to",
            "spring",
            "--from",
            "auto",
            "--stride",
            "0",
            "--chain-id",
            &chain_id_hex,
            "--verify",
        ])
        .expect("blocks repack v2->spring CLI must parse");
        match blk_cli_spring.command {
            Some(Commands::Blocks(args)) => {
                run_blocks_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("blocks repack v2->spring")
            }
            _ => panic!("expected Blocks subcommand"),
        }
        assert_eq!(
            BlockLog::open(&blk_spring).expect("reopen spring").format(),
            BlockLogFormat::Spring
        );

        // 3. Parse & execute `antelope-node ship repack` end-to-end (`NativeV1 -> NativeV2 -> Spring`).
        let ship_v1 = tmp.path().join("ship-v1");
        let ship_v2 = tmp.path().join("ship-v2");
        let ship_spring = tmp.path().join("ship-spring");
        {
            let mut store = ShipDiskStore::open(&ship_v1).expect("open NativeV1 ship");
            for bn in 10u32..=19 {
                let mut id_bytes = [0x33u8; 32];
                id_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
                let mut prev_bytes = [0x33u8; 32];
                prev_bytes[0..4].copy_from_slice(&(bn - 1).to_be_bytes());
                let id = Checksum256::from_bytes(id_bytes);
                let rec = ShipBlockRecord {
                    block_num: bn,
                    block_id: id,
                    prev_block_id: Some(Checksum256::from_bytes(prev_bytes)),
                    raw_block: Some(vec![0x11; 64]),
                    traces: Some(vec![0x22; 128]),
                    deltas: Some(vec![0x33; 256]),
                    finality_data: Some(vec![0x44; 48]),
                };
                let pos = BlockPosition {
                    block_num: bn,
                    block_id: id,
                };
                store
                    .replace_or_append_with_lib(&rec, pos)
                    .expect("append ship block");
            }
            store.sync_all().expect("sync v1 ship");
        }

        let ship_cli_v2 = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            ship_v1.to_str().unwrap(),
            "--dst",
            ship_v2.to_str().unwrap(),
            "--to",
            "native-v2",
            "--from",
            "auto",
            "--from-block",
            "10",
            "--to-block",
            "19",
            "--stride",
            "0",
            "--no-raw-block",
            "--verify",
        ])
        .expect("ship repack v1->v2 CLI must parse");
        match ship_cli_v2.command {
            Some(Commands::Ship(args)) => {
                run_ship_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("ship repack v1->v2")
            }
            _ => panic!("expected Ship subcommand"),
        }
        {
            let reopened = ShipDiskStore::open(&ship_v2).expect("reopen v2 ship");
            assert_eq!(reopened.format(), ShipStorageFormat::NativeV2);
            let rec10 = reopened.get_block(10).expect("get 10").expect("present");
            assert_eq!(rec10.raw_block, None, "--no-raw-block must omit raw_block");
            assert_eq!(rec10.traces.as_deref(), Some(&[0x22; 128][..]));
        }

        let ship_cli_spring = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            ship_v2.to_str().unwrap(),
            "--dst",
            ship_spring.to_str().unwrap(),
            "--to",
            "spring",
            "--from",
            "native-v2",
            "--stride",
            "0",
            "--zlib-level",
            "1",
            "--verify",
        ])
        .expect("ship repack v2->spring CLI must parse");
        match ship_cli_spring.command {
            Some(Commands::Ship(args)) => {
                run_ship_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("ship repack v2->spring")
            }
            _ => panic!("expected Ship subcommand"),
        }
        assert_eq!(
            ShipDiskStore::open(&ship_spring)
                .expect("reopen spring ship")
                .format(),
            ShipStorageFormat::Spring
        );

        // 4. Verify structured summary output contains all required fields.
        let sample_report = RepackReport {
            blocks_processed: 10,
            first_block_num: 100,
            last_block_num: 109,
            src_bytes: 100_000,
            dst_bytes: 12_500,
            compression_ratio: 8.0,
            verified_blocks: 10,
            elapsed_ms: 42,
        };
        let summary = format_repack_summary(
            "blocks",
            RepackFormat::Spring,
            RepackFormat::NativeV2,
            &sample_report,
        );
        assert!(summary.contains("blocks_processed:  10"));
        assert!(summary.contains("100000 -> 12500"));
        assert!(summary.contains("compression_ratio: 8.00x"));
        assert!(summary.contains("verified_blocks:   10"));
        assert!(summary.contains("elapsed_ms:        42"));
    }

    #[tokio::test]
    async fn ship_diff_cli_writes_json_report_and_returns_exit_codes() {
        use std::net::{IpAddr, Ipv4Addr};

        use crate::ship_diff::{SHIP_DIFF_REPORT_SCHEMA, ShipDiffReport};
        use crate::ship_server::{
            BlockPosition, ShipArchive, ShipBlockRecord, ShipServer, ShipServerConfig,
        };

        let make_server = |chain_tag: u8, tamper_block: Option<u32>| async move {
            let chain_id = Checksum256::from_bytes([chain_tag; 32]);
            let archive = ShipArchive::new(chain_id, 64, true, true, true);
            for bn in 1u32..=5 {
                let mut block_id = [0u8; 32];
                block_id[0..4].copy_from_slice(&bn.to_be_bytes());
                let mut prev_id = [0u8; 32];
                prev_id[0..4].copy_from_slice(&(bn - 1).to_be_bytes());
                let mut deltas = vec![0xD0, bn as u8, 0x01, 0x02];
                if tamper_block == Some(bn) {
                    deltas[2] ^= 0xFF;
                }
                let pos = BlockPosition {
                    block_num: bn,
                    block_id: Checksum256::from_bytes(block_id),
                };
                archive.record_block(
                    ShipBlockRecord {
                        block_num: bn,
                        block_id: pos.block_id,
                        prev_block_id: Some(Checksum256::from_bytes(prev_id)),
                        raw_block: Some(vec![0xB0, bn as u8]),
                        traces: Some(vec![0x00]),
                        deltas: Some(deltas),
                        finality_data: Some(vec![0xF0, bn as u8]),
                    },
                    pos,
                    pos,
                );
            }
            let cfg = ShipServerConfig::new(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0));
            ShipServer::bind(cfg, archive).await.expect("bind ship")
        };

        let spring = make_server(0xAA, None).await;
        let rust_clean = make_server(0xAA, None).await;
        let rust_tampered = make_server(0xAA, Some(3)).await;
        let rust_wrong_chain = make_server(0xBB, None).await;
        let tmp = tempfile::tempdir().expect("tempdir");

        // 1. Clean streams -> exit 0 + valid JSON file.
        let clean_json = tmp.path().join("reports").join("clean.json");
        let clean_cli = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "diff",
            "--spring",
            &format!("ws://{}", spring.local_addr()),
            "--rust",
            &format!("ws://{}", rust_clean.local_addr()),
            "--json-out",
            clean_json.to_str().unwrap(),
        ])
        .expect("parse clean cli");
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Diff(clean_args),
        })) = clean_cli.command
        else {
            panic!("expected ship diff");
        };
        assert_eq!(execute_ship_diff(clean_args).await.expect("clean run"), 0);
        let parsed: ShipDiffReport =
            serde_json::from_slice(&std::fs::read(&clean_json).expect("read clean json"))
                .expect("parse clean json");
        assert_eq!(parsed.schema, SHIP_DIFF_REPORT_SCHEMA);
        assert_eq!(parsed.blocks_compared, 5);
        assert_eq!(parsed.divergent_blocks, 0);

        // 2. Single-byte tamper -> exit 1 + exact divergence in JSON file.
        let div_json = tmp.path().join("diverged.json");
        let div_cli = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "diff",
            "--spring",
            &format!("ws://{}", spring.local_addr()),
            "--rust",
            &format!("ws://{}", rust_tampered.local_addr()),
            "--json-out",
            div_json.to_str().unwrap(),
        ])
        .expect("parse div cli");
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Diff(div_args),
        })) = div_cli.command
        else {
            panic!("expected ship diff");
        };
        assert_eq!(execute_ship_diff(div_args).await.expect("div run"), 1);
        let parsed: ShipDiffReport =
            serde_json::from_slice(&std::fs::read(&div_json).expect("read div json"))
                .expect("parse div json");
        assert_eq!(parsed.divergent_blocks, 1);
        assert_eq!(parsed.divergences[0].block_num, 3);
        assert_eq!(parsed.divergences[0].fields[0].field, "deltas");
        assert_eq!(parsed.divergences[0].fields[0].first_diff_offset, Some(2));

        // 3. chain_id mismatch -> exit 2.
        let err_cli = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "diff",
            "--spring",
            &format!("ws://{}", spring.local_addr()),
            "--rust",
            &format!("ws://{}", rust_wrong_chain.local_addr()),
        ])
        .expect("parse err cli");
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Diff(err_args),
        })) = err_cli.command
        else {
            panic!("expected ship diff");
        };
        assert_eq!(execute_ship_diff(err_args).await.expect("err run"), 2);

        spring.wait_stopped().await;
        rust_clean.wait_stopped().await;
        rust_tampered.wait_stopped().await;
        rust_wrong_chain.wait_stopped().await;
    }

    #[test]
    fn cli_init_genesis_and_run_genesis_flags_work_and_fail_closed_on_conflicts() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let spec_path = tmp.path().join("spec.toml");
        std::fs::write(
            &spec_path,
            r#"
[network]
name = "cli-genesis-test"
chain_id = "1111111111111111111111111111111111111111111111111111111111111111"

[timing]
block_interval_ms = 500
epoch_ms = 946684800000
blocks_per_round = 12

[identity]
system_account = "eosio"
system_account_prefix = "eosio."
default_key_prefix = "EOS"
"#,
        )
        .expect("write spec");

        let sk = PrivateKey::from_k1_bytes([0x21; 32]).unwrap();
        let pk_str = format_ecdsa_public_key(&sk.public_key()).unwrap();
        let bls_sk = bls_secret_key_from_seed(&[0x31; 32]).unwrap();
        let bls_pk_str = bls_public_key_to_str(&bls_public_key_from_secret(&bls_sk).unwrap());

        let genesis_path = tmp.path().join("genesis.json");
        std::fs::write(
            &genesis_path,
            format!(
                r#"{{
                    "initial_timestamp": "2026-12-10T00:00:00.000",
                    "initial_key": "{pk_str}"
                }}"#
            ),
        )
        .expect("write genesis.json");
        let out_path = tmp.path().join("genesis.bin");

        // 1. `init-genesis` succeeds with `--finalizer-key` and produces valid report.
        let cli = Cli::try_parse_from([
            "antelope-node",
            "init-genesis",
            "--spec",
            spec_path.to_str().unwrap(),
            "--genesis-json",
            genesis_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--finalizer-key",
            &bls_pk_str,
            "--json",
        ])
        .expect("parse init-genesis");
        let Some(Commands::InitGenesis(init_args)) = cli.command else {
            panic!("expected InitGenesis");
        };
        let registry = ProfileRegistry::builtin_spring_only();
        let report = execute_init_genesis(init_args, &registry).expect("execute init-genesis");
        assert_eq!(report.genesis_block_num, 1);
        assert_eq!(report.finalizer_count, 1);
        assert_eq!(report.finalizer_threshold, 1);
        assert!(out_path.is_file());

        // 2. `--chain-id` verification rejects mismatch, accepts exact match.
        let bad_cli = Cli::try_parse_from([
            "antelope-node",
            "init-genesis",
            "--spec",
            spec_path.to_str().unwrap(),
            "--genesis-json",
            genesis_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--finalizer-key",
            &bls_pk_str,
            "--chain-id",
            "2222222222222222222222222222222222222222222222222222222222222222",
        ])
        .expect("parse bad chain-id init-genesis");
        let Some(Commands::InitGenesis(bad_args)) = bad_cli.command else {
            panic!("expected InitGenesis");
        };
        assert!(execute_init_genesis(bad_args, &registry).is_err());

        let good_cli = Cli::try_parse_from([
            "antelope-node",
            "init-genesis",
            "--spec",
            spec_path.to_str().unwrap(),
            "--genesis-json",
            genesis_path.to_str().unwrap(),
            "--out",
            out_path.to_str().unwrap(),
            "--finalizer-key",
            &bls_pk_str,
            "--chain-id",
            &report.chain_id,
        ])
        .expect("parse matching chain-id init-genesis");
        let Some(Commands::InitGenesis(good_args)) = good_cli.command else {
            panic!("expected InitGenesis");
        };
        let report2 =
            execute_init_genesis(good_args, &registry).expect("matching chain-id succeeds");
        assert_eq!(report2.snapshot_sha256, report.snapshot_sha256);

        // 3. `run --genesis-json` resolves cleanly and rejects `--snapshot` / `--reset-from-snapshot`.
        let run_ok = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            spec_path.to_str().unwrap(),
            "--genesis-json",
            genesis_path.to_str().unwrap(),
            "--finalizer-key",
            &bls_pk_str,
        ])
        .expect("parse run --genesis-json");
        let Some(Commands::Run(run_args)) = run_ok.command else {
            panic!("expected Run");
        };
        let (_, resolved) = run_args.resolve().expect("resolve run --genesis-json");
        assert_eq!(
            resolved.genesis_json.as_deref(),
            Some(genesis_path.as_path())
        );
        assert_eq!(resolved.genesis_finalizer_keys, vec![bls_pk_str.clone()]);

        let run_conflict = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            spec_path.to_str().unwrap(),
            "--genesis-json",
            genesis_path.to_str().unwrap(),
            "--snapshot",
            out_path.to_str().unwrap(),
        ])
        .expect("parse conflicting run");
        let Some(Commands::Run(conflict_args)) = run_conflict.command else {
            panic!("expected Run");
        };
        assert!(conflict_args.resolve().is_err());

        let run_reset_conflict = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            spec_path.to_str().unwrap(),
            "--genesis-json",
            genesis_path.to_str().unwrap(),
            "--reset-from-snapshot",
        ])
        .expect("parse reset conflicting run");
        let Some(Commands::Run(reset_args)) = run_reset_conflict.command else {
            panic!("expected Run");
        };
        assert!(reset_args.resolve().is_err());
    }

    #[test]
    fn run_cli_disk_guard_flags_parse_and_resolve() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "run",
            "--spec",
            "specs/vaulta.toml",
            "--max-disk-usage-pct",
            "96.5",
            "--min-free-disk-gb",
            "12.5",
            "--disk-check-interval-secs",
            "5",
        ])
        .expect("parse run disk-guard CLI flags");
        let Some(Commands::Run(run_args)) = cli.command else {
            panic!("expected Run");
        };
        let (_, resolved) = run_args.resolve().expect("resolve disk-guard CLI flags");
        assert_eq!(resolved.disk_guard.max_disk_usage_pct, 96.5);
        assert_eq!(resolved.disk_guard.min_free_disk_gb, 12.5);
        assert_eq!(resolved.disk_guard.check_interval_secs, 5);
        assert_eq!(resolved.storage_config().disk_guard, resolved.disk_guard);

        // Verify defaults when CLI disk-guard flags are omitted.
        let default_cli =
            Cli::try_parse_from(["antelope-node", "run", "--spec", "specs/vaulta.toml"])
                .expect("parse default run CLI");
        let Some(Commands::Run(default_args)) = default_cli.command else {
            panic!("expected Run");
        };
        let (_, default_resolved) = default_args.resolve().expect("resolve default run CLI");
        assert_eq!(default_resolved.disk_guard.max_disk_usage_pct, 98.0);
        assert_eq!(default_resolved.disk_guard.min_free_disk_gb, 4.0);
        assert_eq!(default_resolved.disk_guard.check_interval_secs, 10);
    }

    #[test]
    fn bulk_cli_disk_guard_flags_parse_and_validate_across_all_five_subcommands() {
        let extract_disk_guard = |argv: &[&str]| -> DiskGuardCliArgs {
            let cli = Cli::try_parse_from(argv)
                .unwrap_or_else(|e| panic!("failed parsing {argv:?}: {e}"));
            match cli.command {
                Some(Commands::Replay(a)) => a.disk_guard,
                Some(Commands::Ship(ShipArgs {
                    command: ShipCommands::Backfill(a),
                })) => a.disk_guard,
                Some(Commands::Ship(ShipArgs {
                    command: ShipCommands::Repack(a),
                })) => a.disk_guard,
                Some(Commands::Blocks(BlocksArgs {
                    command: BlocksCommands::Repack(a),
                })) => a.disk_guard,
                Some(Commands::Snapshot(SnapshotArgs {
                    command: SnapshotCommands::Sign(a),
                })) => a.disk_guard,
                other => panic!("unexpected subcommand: {other:?}"),
            }
        };

        let base_invocations: Vec<Vec<&str>> = vec![
            vec![
                "antelope-node",
                "replay",
                "--spec",
                "specs/vaulta.toml",
                "--snapshot",
                "snap.bin",
            ],
            vec![
                "antelope-node",
                "ship",
                "backfill",
                "--chain-spec",
                "specs/alcor-testnet.toml",
                "--genesis-json",
                "genesis.json",
                "--blocks-dir",
                "blocks",
                "--ship-dir",
                "ship-out",
                "--stop-block",
                "100",
            ],
            vec![
                "antelope-node",
                "ship",
                "repack",
                "--src",
                "ship-src",
                "--dst",
                "ship-dst",
                "--to",
                "native-v2",
            ],
            vec![
                "antelope-node",
                "blocks",
                "repack",
                "--src",
                "blocks-src",
                "--dst",
                "blocks-dst",
                "--to",
                "native-v2",
            ],
            vec![
                "antelope-node",
                "snapshot",
                "sign",
                "--file",
                "snap.bin",
                "--key-file",
                "keys.txt",
            ],
        ];

        for base in &base_invocations {
            // 1. Omitted flags resolve to safe defaults (`98.0%`, `4.0 GiB`, `10s`).
            let defaults = extract_disk_guard(base)
                .resolve_disk_guard_config()
                .expect("default disk guard flags must validate");
            assert_eq!(defaults, DiskGuardConfig::default());
            assert!(defaults.is_enabled());

            // 2. Explicit custom overrides parse & validate cleanly.
            let mut custom_argv = base.clone();
            custom_argv.extend_from_slice(&[
                "--max-disk-usage-pct",
                "95.5",
                "--min-free-disk-gb",
                "12.25",
                "--disk-check-interval-secs",
                "5",
            ]);
            let custom = extract_disk_guard(&custom_argv)
                .resolve_disk_guard_config()
                .expect("custom disk guard flags must validate");
            assert_eq!(custom.max_disk_usage_pct, 95.5);
            assert_eq!(custom.min_free_disk_gb, 12.25);
            assert_eq!(custom.check_interval_secs, 5);

            // 3. Zero disables both thresholds cleanly.
            let mut disabled_argv = base.clone();
            disabled_argv.extend_from_slice(&[
                "--max-disk-usage-pct",
                "0",
                "--min-free-disk-gb",
                "0",
            ]);
            let disabled = extract_disk_guard(&disabled_argv)
                .resolve_disk_guard_config()
                .expect("zero disables cleanly");
            assert!(!disabled.is_enabled());
        }

        // 4. Bounds validation matches `config.rs` (`0.0..<100.0`, `>= 0.0`, `1..=3600`).
        for bad in [
            DiskGuardCliArgs {
                max_disk_usage_pct: Some(100.0),
                ..Default::default()
            },
            DiskGuardCliArgs {
                max_disk_usage_pct: Some(-0.5),
                ..Default::default()
            },
            DiskGuardCliArgs {
                max_disk_usage_pct: Some(f64::NAN),
                ..Default::default()
            },
            DiskGuardCliArgs {
                min_free_disk_gb: Some(-1.0),
                ..Default::default()
            },
            DiskGuardCliArgs {
                min_free_disk_gb: Some(f64::INFINITY),
                ..Default::default()
            },
            DiskGuardCliArgs {
                disk_check_interval_secs: Some(0),
                ..Default::default()
            },
            DiskGuardCliArgs {
                disk_check_interval_secs: Some(3601),
                ..Default::default()
            },
        ] {
            assert!(
                bad.resolve_disk_guard_config().is_err(),
                "expected invalid disk guard args to fail validation: {bad:?}"
            );
        }
    }

    #[test]
    fn snapshot_sign_disk_guard_preflight_blocks_full_disk_before_writing_manifest() {
        use crate::disk_guard::DiskSpaceSnapshot;

        const GIB: u64 = 1024 * 1024 * 1024;

        struct FixedProber(DiskSpaceSnapshot);
        impl DiskSpaceProber for FixedProber {
            fn probe(&self, _path: &std::path::Path) -> Result<DiskSpaceSnapshot> {
                Ok(self.0)
            }
        }

        let tmp = tempfile::tempdir().expect("tempdir");
        let artifact = tmp.path().join("snapshot-123.bin");
        std::fs::write(&artifact, b"synthetic-snapshot-payload").expect("write artifact");

        let sk = MlDsaSecretKey::generate_from_seed(&[0x42; 32]);
        let key_file = tmp.path().join("mldsa.key");
        std::fs::write(
            &key_file,
            format!(
                "{}=KEY:{}\n",
                sk.public_key().to_pub_string(),
                sk.to_pvt_string()
            ),
        )
        .expect("write key file");

        let full_snap = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: GIB, // 99% used
            reserved_bytes: 0,
            fs_id: Some(55),
        };
        let healthy_snap = DiskSpaceSnapshot {
            total_bytes: 100 * GIB,
            available_bytes: 50 * GIB,
            reserved_bytes: 0,
            fs_id: Some(55),
        };

        // 1. Default manifest path (`<file>.mldsa.json`) fails pre-flight on full disk without
        //    creating the manifest file.
        let default_manifest = default_manifest_path(&artifact);
        let err_default = run_snapshot_sign_with_prober(
            SnapshotSignArgs {
                file: artifact.clone(),
                key_file: key_file.clone(),
                out: None,
                chain_id: None,
                block_num: Some(123),
                pubkey: None,
                json: false,
                disk_guard: DiskGuardCliArgs::default(),
            },
            Arc::new(FixedProber(full_snap)),
        )
        .expect_err("99% full mount must fail snapshot sign pre-flight");
        assert!(
            err_default
                .to_string()
                .contains("disk free-space threshold exceeded"),
            "unexpected error: {err_default:#}"
        );
        assert!(
            !default_manifest.exists(),
            "default manifest must not be created when pre-flight trips"
        );

        // 2. Explicit `--out` in a non-existent nested subdirectory fails pre-flight without
        //    creating the subdirectory or manifest file.
        let nested_out_dir = tmp.path().join("nested-manifests");
        let explicit_out = nested_out_dir.join("custom.mldsa.json");
        let err_explicit = run_snapshot_sign_with_prober(
            SnapshotSignArgs {
                file: artifact.clone(),
                key_file: key_file.clone(),
                out: Some(explicit_out.clone()),
                chain_id: None,
                block_num: Some(123),
                pubkey: None,
                json: true,
                disk_guard: DiskGuardCliArgs::default(),
            },
            Arc::new(FixedProber(full_snap)),
        )
        .expect_err("99% full mount must fail explicit --out snapshot sign pre-flight");
        assert!(
            err_explicit
                .to_string()
                .contains("disk free-space threshold exceeded"),
            "unexpected error: {err_explicit:#}"
        );
        assert!(!nested_out_dir.exists());
        assert!(!explicit_out.exists());

        // 3. Healthy disk succeeds and produces a valid manifest.
        run_snapshot_sign_with_prober(
            SnapshotSignArgs {
                file: artifact.clone(),
                key_file: key_file.clone(),
                out: Some(explicit_out.clone()),
                chain_id: None,
                block_num: Some(123),
                pubkey: None,
                json: false,
                disk_guard: DiskGuardCliArgs::default(),
            },
            Arc::new(FixedProber(healthy_snap)),
        )
        .expect("healthy disk must allow snapshot sign");
        assert!(explicit_out.is_file());

        // 4. Disabling both thresholds (`0 / 0`) succeeds even on a 99% full mock disk.
        run_snapshot_sign_with_prober(
            SnapshotSignArgs {
                file: artifact,
                key_file,
                out: None,
                chain_id: None,
                block_num: Some(123),
                pubkey: None,
                json: false,
                disk_guard: DiskGuardCliArgs {
                    max_disk_usage_pct: Some(0.0),
                    min_free_disk_gb: Some(0.0),
                    disk_check_interval_secs: None,
                },
            },
            Arc::new(FixedProber(full_snap)),
        )
        .expect("disabled disk guard must bypass full mock disk");
        assert!(default_manifest.is_file());
    }

    #[test]
    fn repack_verify_flag_defaults_digest_and_full() {
        let absent = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = absent.command
        else {
            panic!("expected blocks repack");
        };
        assert_eq!(args.verify, None);
        assert_eq!(repack_verify_mode(args.verify), RepackVerifyMode::Off);

        let bare = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--verify",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = bare.command
        else {
            panic!("expected blocks repack");
        };
        assert_eq!(args.verify, Some(RepackVerifyArg::Digest));

        let digest = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--verify=digest",
        ])
        .unwrap();
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Repack(args),
        })) = digest.command
        else {
            panic!("expected ship repack");
        };
        assert_eq!(args.verify, Some(RepackVerifyArg::Digest));
        assert_eq!(repack_verify_mode(args.verify), RepackVerifyMode::Digest);

        let full = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "spring",
            "--verify=full",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = full.command
        else {
            panic!("expected blocks repack");
        };
        assert_eq!(args.verify, Some(RepackVerifyArg::Full));
        assert_eq!(repack_verify_mode(args.verify), RepackVerifyMode::Full);

        let with_jobs = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--verify",
            "--jobs",
            "4",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = with_jobs.command
        else {
            panic!("expected blocks repack");
        };
        assert_eq!(args.verify, Some(RepackVerifyArg::Digest));
        assert_eq!(args.jobs, 4);

        assert!(
            Cli::try_parse_from([
                "antelope-node",
                "blocks",
                "repack",
                "--src",
                "src",
                "--dst",
                "dst",
                "--to",
                "native-v2",
                "--verify=bogus",
            ])
            .is_err()
        );
    }

    #[test]
    fn repack_jobs_flag_defaults_and_parses() {
        let cli = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = cli.command
        else {
            panic!("expected blocks repack");
        };
        assert_eq!(args.jobs, 1);

        let cli = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--jobs",
            "0",
        ])
        .unwrap();
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Repack(args),
        })) = cli.command
        else {
            panic!("expected ship repack");
        };
        assert_eq!(args.jobs, 0);

        let cli = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--jobs",
            "4",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = cli.command
        else {
            panic!("expected blocks repack");
        };
        assert_eq!(args.jobs, 4);
    }

    #[test]
    fn repack_resume_flag_parses_for_blocks_and_ship() {
        let blk_default = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = blk_default.command
        else {
            panic!("expected blocks repack");
        };
        assert!(!args.resume);

        let blk_resume = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--resume",
            "--jobs",
            "4",
        ])
        .unwrap();
        let Some(Commands::Blocks(BlocksArgs {
            command: BlocksCommands::Repack(args),
        })) = blk_resume.command
        else {
            panic!("expected blocks repack");
        };
        assert!(args.resume);
        assert_eq!(args.jobs, 4);

        let ship_resume = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            "src",
            "--dst",
            "dst",
            "--to",
            "native-v2",
            "--resume",
        ])
        .unwrap();
        let Some(Commands::Ship(ShipArgs {
            command: ShipCommands::Repack(args),
        })) = ship_resume.command
        else {
            panic!("expected ship repack");
        };
        assert!(args.resume);
    }

    #[tokio::test]
    async fn repack_resume_cli_recovers_interrupted_blocks_and_ship_repack() {
        use std::str::FromStr;

        use antelope_primitives::{
            BlockHeader, BlockSlot, FcEncode, Name, SignedBlock, SignedBlockHeader, WireSignature,
        };

        use crate::block_log::BlockLog;
        use crate::ship_server::{BlockPosition, ShipBlockRecord};
        use crate::ship_store::ShipDiskStore;

        let tmp = tempfile::tempdir().expect("tempdir");
        let blocks_src = tmp.path().join("blocks-src");
        let blocks_dst = tmp.path().join("blocks-dst");
        {
            let mut log = BlockLog::open(&blocks_src).expect("open v1 blocks");
            let mut prev = Checksum256::ZERO;
            for bn in 1u32..=20 {
                let sb = SignedBlock {
                    signed_header: SignedBlockHeader {
                        header: BlockHeader {
                            timestamp: BlockSlot::new(1000 + bn),
                            producer: Name::from_str("proda").unwrap(),
                            confirmed: 0,
                            previous: prev,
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
                let raw = sb.to_fc_bytes().unwrap();
                let id = sb.block_id().unwrap();
                log.append_raw(bn, id, &raw).unwrap();
                prev = id;
            }
            log.sync_all().unwrap();
        }

        // First run aborts mid-way via test failpoint, leaving `.antelope.repack.incomplete`.
        crate::repack::set_abort_after_block_for_test(Some(10));
        let first_cli = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            blocks_src.to_str().unwrap(),
            "--dst",
            blocks_dst.to_str().unwrap(),
            "--to",
            "native-v2",
            "--stride",
            "0",
            "--verify",
        ])
        .unwrap();
        let err = match first_cli.command {
            Some(Commands::Blocks(args)) => {
                run_blocks_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .unwrap_err()
            }
            _ => panic!("expected blocks"),
        };
        crate::repack::set_abort_after_block_for_test(None);
        assert!(
            format!("{err:#}").contains("injected repack crash"),
            "{err:#}"
        );
        assert!(
            blocks_dst.join(".antelope.repack.incomplete").is_file(),
            "interrupted CLI blocks repack must leave marker"
        );

        // Second run with `--resume` recovers cleanly, verifies, and removes the marker.
        let resume_cli = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            blocks_src.to_str().unwrap(),
            "--dst",
            blocks_dst.to_str().unwrap(),
            "--to",
            "native-v2",
            "--stride",
            "0",
            "--verify",
            "--resume",
        ])
        .unwrap();
        match resume_cli.command {
            Some(Commands::Blocks(args)) => {
                run_blocks_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("resumed CLI blocks repack must succeed");
            }
            _ => panic!("expected blocks"),
        }
        assert!(!blocks_dst.join(".antelope.repack.incomplete").exists());

        // Re-running `--resume` on a completed destination (no marker) must fail closed.
        let again_cli = Cli::try_parse_from([
            "antelope-node",
            "blocks",
            "repack",
            "--src",
            blocks_src.to_str().unwrap(),
            "--dst",
            blocks_dst.to_str().unwrap(),
            "--to",
            "native-v2",
            "--stride",
            "0",
            "--resume",
        ])
        .unwrap();
        let err = match again_cli.command {
            Some(Commands::Blocks(args)) => {
                run_blocks_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .unwrap_err()
            }
            _ => panic!("expected blocks"),
        };
        let err_msg = format!("{err:#}");
        assert!(
            err_msg.contains("no incomplete repack marker")
                && err_msg.contains("already completed")
                && err_msg.contains("--verify"),
            "{err_msg}"
        );

        // Also exercise `ship repack --resume` end-to-end.
        let ship_src = tmp.path().join("ship-src");
        let ship_dst = tmp.path().join("ship-dst");
        {
            let mut store = ShipDiskStore::open(&ship_src).unwrap();
            for bn in 10u32..=25 {
                let mut id_bytes = [0x44u8; 32];
                id_bytes[0..4].copy_from_slice(&bn.to_be_bytes());
                let mut prev_bytes = [0x44u8; 32];
                prev_bytes[0..4].copy_from_slice(&(bn - 1).to_be_bytes());
                let id = Checksum256::from_bytes(id_bytes);
                let rec = ShipBlockRecord {
                    block_num: bn,
                    block_id: id,
                    prev_block_id: Some(Checksum256::from_bytes(prev_bytes)),
                    raw_block: Some(vec![0x11; 64]),
                    traces: Some(vec![0x22; 128]),
                    deltas: Some(vec![0x33; 128]),
                    finality_data: Some(vec![0x44; 48]),
                };
                store
                    .replace_or_append_with_lib(
                        &rec,
                        BlockPosition {
                            block_num: bn,
                            block_id: id,
                        },
                    )
                    .unwrap();
            }
            store.sync_all().unwrap();
        }
        crate::repack::set_abort_after_block_for_test(Some(18));
        let ship_first = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            ship_src.to_str().unwrap(),
            "--dst",
            ship_dst.to_str().unwrap(),
            "--to",
            "native-v2",
            "--stride",
            "0",
            "--verify",
        ])
        .unwrap();
        let err = match ship_first.command {
            Some(Commands::Ship(args)) => {
                run_ship_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .unwrap_err()
            }
            _ => panic!("expected ship"),
        };
        crate::repack::set_abort_after_block_for_test(None);
        assert!(
            format!("{err:#}").contains("injected repack crash"),
            "{err:#}"
        );
        assert!(ship_dst.join(".antelope.repack.incomplete").is_file());

        let ship_resume = Cli::try_parse_from([
            "antelope-node",
            "ship",
            "repack",
            "--src",
            ship_src.to_str().unwrap(),
            "--dst",
            ship_dst.to_str().unwrap(),
            "--to",
            "native-v2",
            "--stride",
            "0",
            "--verify",
            "--resume",
        ])
        .unwrap();
        match ship_resume.command {
            Some(Commands::Ship(args)) => {
                run_ship_cmd(args, &ProfileRegistry::builtin_spring_only())
                    .await
                    .expect("resumed CLI ship repack must succeed");
            }
            _ => panic!("expected ship"),
        }
        assert!(!ship_dst.join(".antelope.repack.incomplete").exists());
    }

    #[test]
    fn mldsa_shadow_capture_flag_validates_guards_and_falls_back_on_replay_and_shadow() {
        let root = tempfile::tempdir().expect("tempdir");
        let spec = root.path().join("chain.toml");
        let snap = root.path().join("snap.bin");
        let blocks = root.path().join("blocks.bin");
        let redb = root.path().join("state.redb");
        let mdbx_dir = root.path().join("state-mdbx");
        let temp_dir = root.path().join("staging-tmp");
        let tx_log = root.path().join("tx_access.ndjson");
        let clean_capture = root.path().join("external").join("mldsa_capture.jsonl");

        std::fs::write(&spec, b"").unwrap();
        std::fs::write(&snap, b"snap").unwrap();
        std::fs::write(&blocks, b"blocks").unwrap();
        std::fs::write(&redb, b"redb").unwrap();
        std::fs::create_dir_all(&mdbx_dir).unwrap();
        std::fs::create_dir_all(&temp_dir).unwrap();

        let parse_replay = |capture: &std::path::Path| -> ReplayArgs {
            let cli = Cli::try_parse_from([
                "antelope-node",
                "replay",
                "--spec",
                spec.to_str().unwrap(),
                "--snapshot",
                snap.to_str().unwrap(),
                "--backend",
                "mdbx",
                "--mdbx-path",
                mdbx_dir.to_str().unwrap(),
                "--temp-dir",
                temp_dir.to_str().unwrap(),
                "--blocks-file",
                blocks.to_str().unwrap(),
                "--tx-access-log",
                tx_log.to_str().unwrap(),
                "--mldsa-shadow-capture",
                capture.to_str().unwrap(),
            ])
            .expect("valid replay CLI parse");
            match cli.command {
                Some(Commands::Replay(args)) => args,
                _ => panic!("expected Replay subcommand"),
            }
        };

        // 1. Reject path inside --mdbx-path (including `..` traversal).
        let err = parse_replay(&mdbx_dir.join("sub").join("..").join("cap.jsonl"))
            .validate_mldsa_shadow_capture()
            .expect_err("path inside --mdbx-path must be rejected");
        assert!(
            err.to_string().contains("--mdbx-path"),
            "unexpected error: {err:#}"
        );

        // 2. Reject path inside --temp-dir (including `..` traversal).
        let err = parse_replay(&temp_dir.join("nested").join("..").join("cap.jsonl"))
            .validate_mldsa_shadow_capture()
            .expect_err("path inside --temp-dir must be rejected");
        assert!(
            err.to_string().contains("--temp-dir"),
            "unexpected error: {err:#}"
        );

        // 3. Reject collision with --tx-access-log (including `..` spelling).
        let err = parse_replay(&root.path().join("x").join("..").join("tx_access.ndjson"))
            .validate_mldsa_shadow_capture()
            .expect_err("collision with --tx-access-log must be rejected");
        assert!(
            err.to_string().contains("--tx-access-log"),
            "unexpected error: {err:#}"
        );

        // 4. Reject collisions with --spec, --snapshot, and --blocks-file.
        let err = parse_replay(&spec)
            .validate_mldsa_shadow_capture()
            .expect_err("collision with --spec must be rejected");
        assert!(
            err.to_string().contains("--spec"),
            "unexpected error: {err:#}"
        );
        let err = parse_replay(&root.path().join(".").join("snap.bin"))
            .validate_mldsa_shadow_capture()
            .expect_err("collision with --snapshot must be rejected");
        assert!(
            err.to_string().contains("--snapshot"),
            "unexpected error: {err:#}"
        );
        let err = parse_replay(&blocks)
            .validate_mldsa_shadow_capture()
            .expect_err("collision with --blocks-file must be rejected");
        assert!(
            err.to_string().contains("--blocks-file"),
            "unexpected error: {err:#}"
        );

        // 4b. Reject replay internal staging scratch directory (`.replay-tmp`).
        let replay_redb_cli = Cli::try_parse_from([
            "antelope-node",
            "replay",
            "--spec",
            spec.to_str().unwrap(),
            "--snapshot",
            snap.to_str().unwrap(),
            "--backend",
            "redb",
            "--redb-path",
            redb.to_str().unwrap(),
            "--mldsa-shadow-capture",
            root.path()
                .join(replay::REPLAY_TMP_DIR_NAME)
                .join("cap.jsonl")
                .to_str()
                .unwrap(),
        ])
        .expect("valid replay redb CLI parse");
        match replay_redb_cli.command {
            Some(Commands::Replay(args)) => {
                let err = args
                    .validate_mldsa_shadow_capture()
                    .expect_err("path inside .replay-tmp scratch dir must be rejected");
                assert!(
                    err.to_string().contains("staging scratch directory"),
                    "unexpected error: {err:#}"
                );
            }
            _ => panic!("expected Replay subcommand"),
        }

        // 5. Reject an existing directory, non-directory ancestor, or symlink at capture path.
        let existing_dir = root.path().join("existing-dir");
        std::fs::create_dir_all(&existing_dir).unwrap();
        let err = parse_replay(&existing_dir)
            .validate_mldsa_shadow_capture()
            .expect_err("existing directory must be rejected");
        assert!(
            err.to_string().contains("regular file"),
            "unexpected error: {err:#}"
        );

        let blocking_file = root.path().join("not-a-directory.txt");
        std::fs::write(&blocking_file, b"sentinel").unwrap();
        for bad_path in [
            blocking_file.join("cap.jsonl"),
            blocking_file.join("nested").join("cap.jsonl"),
        ] {
            let err = parse_replay(&bad_path)
                .validate_mldsa_shadow_capture()
                .expect_err("path under a regular-file ancestor must be rejected");
            assert!(
                err.to_string().contains("non-directory ancestor"),
                "unexpected error for {}: {err:#}",
                bad_path.display()
            );
        }
        assert_eq!(std::fs::read(&blocking_file).unwrap(), b"sentinel");

        #[cfg(unix)]
        {
            let existing_regular = root.path().join("existing-capture.jsonl");
            std::fs::write(&existing_regular, b"prior-line\n").unwrap();
            let link_to_file = root.path().join("capture-symlink.jsonl");
            std::os::unix::fs::symlink(&existing_regular, &link_to_file).unwrap();
            let err = parse_replay(&link_to_file)
                .validate_mldsa_shadow_capture()
                .expect_err("symlink to regular file must be rejected");
            assert!(
                err.to_string().contains("regular file"),
                "unexpected error: {err:#}"
            );

            let dangling_link = root.path().join("dangling-symlink.jsonl");
            std::os::unix::fs::symlink(root.path().join("missing-target.jsonl"), &dangling_link)
                .unwrap();
            let err = parse_replay(&dangling_link)
                .validate_mldsa_shadow_capture()
                .expect_err("dangling symlink must be rejected");
            assert!(
                err.to_string().contains("regular file"),
                "unexpected error: {err:#}"
            );

            let err = parse_replay(&dangling_link.join("cap.jsonl"))
                .validate_mldsa_shadow_capture()
                .expect_err("dangling symlink ancestor must be rejected");
            assert!(
                err.to_string().contains("non-directory ancestor"),
                "unexpected error: {err:#}"
            );
        }

        // 6. Accept a clean external path without creating the file on disk.
        let clean_args = parse_replay(&clean_capture);
        clean_args
            .validate_mldsa_shadow_capture()
            .expect("clean external path must be accepted");
        assert!(
            !clean_capture.exists(),
            "validation must not create the capture file before a disagreement occurs"
        );
        assert_eq!(
            resolve_mldsa_shadow_disagreement_path(
                clean_args.mldsa_shadow_capture.as_deref(),
                clean_args.temp_dir.as_deref(),
                clean_args.mdbx_path.as_deref(),
                clean_args.redb_path.as_deref(),
            ),
            Some(clean_capture.clone()),
            "explicit --mldsa-shadow-capture must take precedence over implicit fallback dirs"
        );

        // 7. When omitted, implicit fallback uses --temp-dir > --mdbx-path > --redb-path parent.
        assert_eq!(
            resolve_mldsa_shadow_disagreement_path(
                None,
                Some(temp_dir.as_path()),
                Some(mdbx_dir.as_path()),
                Some(redb.as_path()),
            ),
            Some(temp_dir.join("mldsa_shadow_disagreements.jsonl"))
        );
        assert_eq!(
            resolve_mldsa_shadow_disagreement_path(None, None, Some(mdbx_dir.as_path()), None),
            Some(mdbx_dir.join("mldsa_shadow_disagreements.jsonl"))
        );
        assert_eq!(
            resolve_mldsa_shadow_disagreement_path(None, None, None, Some(redb.as_path())),
            Some(root.path().join("mldsa_shadow_disagreements.jsonl"))
        );
        assert_eq!(
            resolve_mldsa_shadow_disagreement_path(None, None, None, None),
            None
        );

        // 8. `shadow` subcommand parses and enforces the same guards (mdbx/temp/redb/scratch).
        let parse_shadow = |capture: &std::path::Path| -> ShadowArgs {
            let cli = Cli::try_parse_from([
                "antelope-node",
                "shadow",
                "--spec",
                spec.to_str().unwrap(),
                "--snapshot",
                snap.to_str().unwrap(),
                "--p2p-peer",
                "127.0.0.1:9876",
                "--reference-rpc",
                "https://rpc.example.invalid",
                "--backend",
                "redb",
                "--redb-path",
                redb.to_str().unwrap(),
                "--mdbx-path",
                mdbx_dir.to_str().unwrap(),
                "--temp-dir",
                temp_dir.to_str().unwrap(),
                "--mldsa-shadow-capture",
                capture.to_str().unwrap(),
            ])
            .expect("valid shadow CLI parse");
            match cli.command {
                Some(Commands::Shadow(args)) => args,
                _ => panic!("expected Shadow subcommand"),
            }
        };

        assert!(
            parse_shadow(&mdbx_dir.join("shadow_cap.jsonl"))
                .validate_mldsa_shadow_capture()
                .unwrap_err()
                .to_string()
                .contains("--mdbx-path")
        );
        assert!(
            parse_shadow(&temp_dir.join("shadow_cap.jsonl"))
                .validate_mldsa_shadow_capture()
                .unwrap_err()
                .to_string()
                .contains("--temp-dir")
        );
        assert!(
            parse_shadow(&redb)
                .validate_mldsa_shadow_capture()
                .unwrap_err()
                .to_string()
                .contains("--redb-path")
        );
        assert!(
            parse_shadow(
                &root
                    .path()
                    .join(shadow::SHADOW_DOWNLOAD_DIR_NAME)
                    .join("cap.jsonl")
            )
            .validate_mldsa_shadow_capture()
            .unwrap_err()
            .to_string()
            .contains("staging scratch directory")
        );
        parse_shadow(&clean_capture)
            .validate_mldsa_shadow_capture()
            .expect("clean external path must be accepted on shadow");
    }
}
