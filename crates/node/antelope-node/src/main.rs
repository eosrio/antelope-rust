//! Layer 5 CLI binary shell for `antelope-node`.
//!
//! All chain specs, snapshot paths, and data directories are provided strictly via
//! CLI flags (or environment variables); zero environment-specific paths, hostnames,
//! or IP addresses are compiled into the binary.

use std::path::PathBuf;

use antelope_chain::ProtocolFeature;
use antelope_finality::QuorumThresholds;
use antelope_primitives::ChainSpec;
use antelope_snapshot::SnapshotVersion;
use anyhow::{Context, Result};
use clap::{Parser, ValueEnum};

/// Operating mode for `antelope-node`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
pub enum NodeMode {
    /// Offline snapshot-forward block-log / SHiP replay verification.
    Replay,
    /// Phase 1 Savanna header, QC, and policy-transition light client.
    LightClient,
    /// Full validating node (Phase 2+).
    Validate,
}

/// Command-line options for `antelope-node`.
#[derive(Debug, Parser)]
#[command(
    name = "antelope-node",
    version,
    about = "Antelope in Rust — independent second node implementation"
)]
pub struct Cli {
    /// Path to a public chain specification TOML file (e.g. `specs/vaulta.toml`).
    #[arg(long, value_name = "PATH")]
    pub chain_spec: PathBuf,

    /// Optional path to a Spring v8 portable snapshot for snapshot-forward bootstrap.
    #[arg(long, value_name = "PATH")]
    pub snapshot: Option<PathBuf>,

    /// Directory for local node state, WAL, and durable `safety.dat` storage.
    #[arg(long, value_name = "PATH", env = "ANTELOPE_DATA_DIR")]
    pub data_dir: PathBuf,

    /// Node operating mode.
    #[arg(long, value_enum, default_value_t = NodeMode::Validate)]
    pub mode: NodeMode,

    /// Validate the chain specification and print resolved consensus parameters, then exit.
    #[arg(long, default_value_t = false)]
    pub validate_only: bool,
}

fn run(cli: Cli) -> Result<()> {
    let spec = ChainSpec::from_toml_file(&cli.chain_spec).with_context(|| {
        format!(
            "failed to load chain spec from {}",
            cli.chain_spec.display()
        )
    })?;

    let bft_reference = QuorumThresholds::standard_bft(21)
        .context("failed to compute reference 21-finalizer BFT quorum thresholds")?;

    tracing::info!(
        network = %spec.network.name,
        chain_id = %spec.network.chain_id,
        block_interval_ms = spec.timing.block_interval_ms,
        blocks_per_round = spec.timing.blocks_per_round,
        data_dir = %cli.data_dir.display(),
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
        "antelope-node: scaffold ready (mode={:?}, data_dir={}); Phase 1/2 runtime engines not yet attached",
        cli.mode,
        cli.data_dir.display()
    );
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    run(cli)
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

        assert_eq!(cli.chain_spec, PathBuf::from("specs/vaulta.toml"));
        assert_eq!(cli.snapshot, Some(PathBuf::from("bootstrap.bin")));
        assert_eq!(cli.data_dir, PathBuf::from("node-data"));
        assert_eq!(cli.mode, NodeMode::Replay);
        assert!(cli.validate_only);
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
                chain_spec: spec_path,
                snapshot: None,
                data_dir: PathBuf::from("unused-validate-only"),
                mode: NodeMode::LightClient,
                validate_only: true,
            };
            run(cli).expect("spec should validate cleanly");
        }
    }
}
