//! Layer 5 CLI binary for `antelope-node` — node shell and Phase 1 Savanna P2P light client.
//!
//! All chain specs, snapshot paths, peer endpoints, RPC URLs, and data directories are
//! provided strictly via CLI flags (or environment variables); zero environment-specific
//! paths, hostnames, or IP addresses are compiled into the binary.

use std::path::PathBuf;
use std::str::FromStr;
use std::time::Duration;

use antelope_chain::ProtocolFeature;
use antelope_finality::QuorumThresholds;
use antelope_node::light_client::{self, LightClientConfig, LightClientRunOptions};
use antelope_node::p2p::{DEFAULT_MAX_FRAME_BYTES, DEFAULT_SYNC_BATCH_SIZE};
use antelope_primitives::{ChainSpec, Checksum256};
use antelope_snapshot::SnapshotVersion;
use anyhow::{Context, Result};
use clap::{Args, Parser, Subcommand, ValueEnum};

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
    #[arg(long, default_value_t = 15)]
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

async fn run_light_client(args: LightClientArgs) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&args.chain_spec).with_context(|| {
        format!(
            "failed to load chain spec from {}",
            args.chain_spec.display()
        )
    })?;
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

fn run_scaffold(cli: Cli) -> Result<()> {
    let chain_spec = cli
        .chain_spec
        .ok_or_else(|| anyhow::anyhow!("--chain-spec <PATH> is required"))?;
    let data_dir = cli.data_dir.unwrap_or_else(|| PathBuf::from("node-data"));

    let spec = ChainSpec::from_toml_file(&chain_spec)
        .with_context(|| format!("failed to load chain spec from {}", chain_spec.display()))?;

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

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    match cli.command {
        Some(Commands::LightClient(args)) => run_light_client(args).await,
        None => run_scaffold(cli),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
            None => panic!("expected LightClient subcommand"),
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
            run_scaffold(cli).expect("spec should validate cleanly");
        }
    }
}
