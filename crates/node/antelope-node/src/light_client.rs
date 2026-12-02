//! Phase 1 Savanna P2P (and auxiliary HTTP RPC) light-client verification driver.
//!
//! Bootstraps [`SavannaBlockHeaderState`] from a Spring v8 portable snapshot, connects
//! to a public Antelope P2P peer (or public HTTP RPC endpoint), streams consecutive
//! `signed_block` messages, and verifies every block header, producer ECDSA signature,
//! `finality_extension`, dual-policy BLS12-381 quorum certificate, policy transition,
//! and two-chain LIB advancement via `antelope-finality`.

use std::fs;
use std::path::PathBuf;
use std::time::{Duration, Instant};

use antelope_finality::{FileSafetyStore, SavannaBlockHeaderState};
use antelope_primitives::{BlockHeader, ChainSpec, Checksum256};
use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::bootstrap::{
    LoadedBootstrap, load_snapshot_bootstrap, load_snapshot_bootstrap_from_url,
};
use crate::p2p::{DEFAULT_SYNC_BATCH_SIZE, NetMessage, P2pClient, P2pError, SignedBlock};
use crate::rpc::RpcBlockClient;

/// Runtime configuration for a Phase 1 Savanna light-client verification run.
#[derive(Debug, Clone)]
pub struct LightClientConfig {
    /// Loaded chain specification (timing + network identity).
    pub spec: ChainSpec,
    /// Optional override for `chain_id` (defaults to `spec.network.chain_id`).
    pub chain_id: Checksum256,
    /// Optional local Spring v8 snapshot path.
    pub snapshot_path: Option<PathBuf>,
    /// Optional public HTTPS Spring v8 snapshot URL (streams only leading 512 KiB).
    pub snapshot_url: Option<String>,
    /// Primary P2P peer endpoint (`HOST:PORT`).
    pub peer: Option<String>,
    /// Auxiliary public HTTP/HTTPS RPC endpoint (`https://...`).
    pub rpc_url: Option<String>,
    /// Maximum number of consecutive blocks to verify before stopping (`None` = follow forever).
    pub max_blocks: Option<u64>,
    /// Optional `SB-04` durable atomic-`fsync` `safety.dat` path.
    pub safety_file: Option<PathBuf>,
    /// Optional path to emit a JSON verification summary report.
    pub json_report: Option<PathBuf>,
    /// Per-request / per-frame socket timeout.
    pub timeout: Duration,
    /// Strict `SB-06` upper bound on incoming P2P frame bytes.
    pub max_frame_bytes: usize,
    /// Maximum blocks requested per `sync_request_message` batch.
    pub sync_batch_size: u32,
}

/// Machine-readable verification metrics emitted at the end of a light-client run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LightClientReport {
    /// Chain name from `--chain-spec`.
    pub network: String,
    /// Hex-encoded 32-byte chain ID.
    pub chain_id: String,
    /// Transport used (`"p2p"` or `"rpc"`).
    pub transport: String,
    /// Public endpoint connected to (`host:port` or `https://...`).
    pub endpoint: String,
    /// Peer agent / server version string reported on handshake or `get_info`.
    pub peer_agent: String,
    /// Peer P2P protocol version (`0` for HTTP RPC).
    pub peer_protocol_version: u16,
    /// Peer reported head block number at connect time.
    pub peer_head_block_num: u32,
    /// Peer reported LIB at connect time.
    pub peer_lib_num: u32,
    /// Snapshot bootstrap block height.
    pub snapshot_block_num: u32,
    /// Snapshot bootstrap block ID (hex).
    pub snapshot_block_id: String,
    /// Initial LIB at snapshot height.
    pub start_lib: u32,
    /// First consecutive block verified after snapshot height.
    pub first_verified_block: u32,
    /// Last consecutive block verified.
    pub last_verified_block: u32,
    /// Block ID of `last_verified_block` (hex).
    pub last_verified_block_id: String,
    /// Final LIB reached at the end of the run.
    pub end_lib: u32,
    /// Total consecutive blocks cryptographically verified.
    pub blocks_verified: u64,
    /// Total BLS12-381 Quorum Certificates verified.
    pub qcs_verified: u64,
    /// Total strong BLS12-381 QCs verified.
    pub strong_qcs: u64,
    /// Total weak BLS12-381 QCs verified.
    pub weak_qcs: u64,
    /// Total blocks where LIB strictly advanced.
    pub lib_advances: u64,
    /// Number of active finalizer policy generation transitions observed.
    pub finalizer_policy_transitions: u64,
    /// Number of active proposer schedule version transitions observed.
    pub proposer_policy_transitions: u64,
    /// Total transaction receipts structurally skipped across verified blocks.
    pub transactions_skipped: u64,
    /// Elapsed wall-clock time for block sync + verification (seconds).
    pub elapsed_secs: f64,
    /// Sustained verified blocks per second (`blocks_verified / elapsed_secs`).
    pub blocks_per_sec: f64,
    /// Whether an `SB-04` `FileSafetyStore` was opened and validated cleanly.
    pub safety_file_verified: bool,
    /// Total valid blocks rejected (must remain `0`).
    pub errors: u64,
}

struct VerificationStats {
    first_verified_block: u32,
    last_verified_block: u32,
    last_verified_block_id: Checksum256,
    blocks_verified: u64,
    qcs_verified: u64,
    strong_qcs: u64,
    weak_qcs: u64,
    lib_advances: u64,
    finalizer_policy_transitions: u64,
    proposer_policy_transitions: u64,
    transactions_skipped: u64,
}

impl VerificationStats {
    fn new(initial: &SavannaBlockHeaderState) -> Self {
        Self {
            first_verified_block: 0,
            last_verified_block: initial.block_num(),
            last_verified_block_id: initial.block_id(),
            blocks_verified: 0,
            qcs_verified: 0,
            strong_qcs: 0,
            weak_qcs: 0,
            lib_advances: 0,
            finalizer_policy_transitions: 0,
            proposer_policy_transitions: 0,
            transactions_skipped: 0,
        }
    }
}

/// Applies one consecutive [`SignedBlock`] to `state`, updating all verification metrics.
fn apply_and_record(
    state: &mut SavannaBlockHeaderState,
    block: &SignedBlock,
    spec: &ChainSpec,
    stats: &mut VerificationStats,
) -> Result<()> {
    let prev_fin_gen = state.active_finalizer_policy().generation;
    let prev_prop_ver = state.active_proposer_policy().proposer_schedule.version;

    let applied = state
        .apply_block_header(&block.header, &block.block_extensions, &spec.timing)
        .with_context(|| {
            format!(
                "Savanna verification failed at block #{} (producer={})",
                block.block_num(),
                block.header.header.producer
            )
        })?;

    if stats.blocks_verified == 0 {
        stats.first_verified_block = applied.block_num;
    }
    stats.blocks_verified += 1;
    stats.last_verified_block = applied.block_num;
    stats.last_verified_block_id = applied.block_id;
    stats.transactions_skipped += u64::from(block.transaction_count);

    if applied.qc_verified {
        stats.qcs_verified += 1;
        if let Some(claim) = applied.verified_qc_claim {
            if claim.is_strong {
                stats.strong_qcs += 1;
            } else {
                stats.weak_qcs += 1;
            }
        }
    }
    if applied.lib_advanced {
        stats.lib_advances += 1;
    }
    if applied.state.active_finalizer_policy().generation != prev_fin_gen {
        stats.finalizer_policy_transitions += 1;
    }
    if applied
        .state
        .active_proposer_policy()
        .proposer_schedule
        .version
        != prev_prop_ver
    {
        stats.proposer_policy_transitions += 1;
    }

    *state = applied.state;
    Ok(())
}

/// Returns the block ID of `state.last_final_block_num()` for P2P handshake advertisements.
fn current_lib_block_id(state: &SavannaBlockHeaderState) -> Checksum256 {
    let lib = state.last_final_block_num();
    state
        .core()
        .get_block_reference(lib)
        .map_or_else(|_| state.block_id(), |r| r.block_id)
}

/// Runs the Phase 1 Savanna light client end-to-end and returns the [`LightClientReport`].
pub async fn run(cfg: LightClientConfig) -> Result<LightClientReport> {
    if cfg.peer.is_none() && cfg.rpc_url.is_none() {
        bail!("must supply --peer <HOST:PORT> or --rpc-url <URL>");
    }

    // 1. Validate optional SB-04 atomic-fsync safety store before network sync.
    let safety_file_verified = if let Some(safety_path) = &cfg.safety_file {
        let store = FileSafetyStore::open(safety_path).with_context(|| {
            format!(
                "failed to open/validate SB-04 safety store at {}",
                safety_path.display()
            )
        })?;
        tracing::info!(
            path = %store.path().display(),
            records = store.records().len(),
            "validated SB-04 FileSafetyStore"
        );
        true
    } else {
        false
    };

    // 2. Bootstrap SavannaBlockHeaderState from local snapshot or remote HTTP prefix.
    let loaded: LoadedBootstrap = match (&cfg.snapshot_path, &cfg.snapshot_url) {
        (Some(path), _) => load_snapshot_bootstrap(path)
            .with_context(|| format!("failed to bootstrap from {}", path.display()))?,
        (None, Some(url)) => load_snapshot_bootstrap_from_url(url, cfg.timeout)
            .await
            .with_context(|| format!("failed to bootstrap from URL {url}"))?,
        (None, None) => bail!("must supply --snapshot <PATH> or --snapshot-url <URL>"),
    };

    let mut state = loaded.state;
    let snapshot_block_num = state.block_num();
    let snapshot_block_id = state.block_id();
    let start_lib = state.last_final_block_num();

    println!(
        "antelope-node light-client: network={} chain_id={} snapshot_v{} block={} lib={} finalizers={} (gen={}, threshold={}) proposers={} (ver={})",
        cfg.spec.network.name,
        cfg.chain_id,
        loaded.snapshot_version.as_u32(),
        snapshot_block_num,
        start_lib,
        state.active_finalizer_policy().finalizers.len(),
        state.active_finalizer_policy().generation,
        state.active_finalizer_policy().threshold,
        state
            .active_proposer_policy()
            .proposer_schedule
            .producers
            .len(),
        state.active_proposer_policy().proposer_schedule.version,
    );

    let mut stats = VerificationStats::new(&state);
    let started = Instant::now();

    let (transport, endpoint, peer_agent, peer_protocol_version, peer_head, peer_lib) =
        if let Some(peer_addr) = &cfg.peer {
            run_p2p_loop(&cfg, peer_addr, &mut state, &mut stats).await?
        } else if let Some(rpc_url) = &cfg.rpc_url {
            run_rpc_loop(&cfg, rpc_url, &mut state, &mut stats).await?
        } else {
            unreachable!()
        };

    let elapsed_secs = started.elapsed().as_secs_f64().max(1e-6);
    let blocks_per_sec = (stats.blocks_verified as f64) / elapsed_secs;

    let report = LightClientReport {
        network: cfg.spec.network.name.clone(),
        chain_id: cfg.chain_id.to_string(),
        transport,
        endpoint,
        peer_agent,
        peer_protocol_version,
        peer_head_block_num: peer_head,
        peer_lib_num: peer_lib,
        snapshot_block_num,
        snapshot_block_id: snapshot_block_id.to_string(),
        start_lib,
        first_verified_block: stats.first_verified_block,
        last_verified_block: stats.last_verified_block,
        last_verified_block_id: stats.last_verified_block_id.to_string(),
        end_lib: state.last_final_block_num(),
        blocks_verified: stats.blocks_verified,
        qcs_verified: stats.qcs_verified,
        strong_qcs: stats.strong_qcs,
        weak_qcs: stats.weak_qcs,
        lib_advances: stats.lib_advances,
        finalizer_policy_transitions: stats.finalizer_policy_transitions,
        proposer_policy_transitions: stats.proposer_policy_transitions,
        transactions_skipped: stats.transactions_skipped,
        elapsed_secs,
        blocks_per_sec,
        safety_file_verified,
        errors: 0,
    };

    println!(
        "antelope-node light-client SUMMARY: network={} transport={} blocks={} ({}..={}) qcs={} (strong={}, weak={}) lib={}->{} (+{} advances) tx_skipped={} rate={:.1} blk/s ({:.2}s)",
        report.network,
        report.transport,
        report.blocks_verified,
        report.first_verified_block,
        report.last_verified_block,
        report.qcs_verified,
        report.strong_qcs,
        report.weak_qcs,
        report.start_lib,
        report.end_lib,
        report.lib_advances,
        report.transactions_skipped,
        report.blocks_per_sec,
        report.elapsed_secs,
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

    Ok(report)
}

async fn run_p2p_loop(
    cfg: &LightClientConfig,
    peer_addr: &str,
    state: &mut SavannaBlockHeaderState,
    stats: &mut VerificationStats,
) -> Result<(String, String, String, u16, u32, u32)> {
    let mut client = P2pClient::connect(peer_addr, cfg.chain_id, cfg.timeout, cfg.max_frame_bytes)
        .await
        .with_context(|| format!("failed to connect P2P peer {peer_addr}"))?;

    let peer_hs = client
        .handshake(
            cfg.chain_id,
            state.last_final_block_num(),
            current_lib_block_id(state),
            state.block_num(),
            state.block_id(),
            cfg.timeout,
        )
        .await
        .with_context(|| format!("P2P handshake failed with {peer_addr}"))?;

    let peer_agent = peer_hs.agent.clone();
    let peer_proto = peer_hs.protocol_version();
    let mut peer_head = peer_hs.fork_db_head_num;
    let peer_lib = peer_hs.fork_db_root_num;

    println!(
        "antelope-node light-client: P2P handshake OK peer={} agent='{}' proto_v={} peer_head={} peer_lib={}",
        peer_addr, peer_agent, peer_proto, peer_head, peer_lib,
    );

    if cfg.max_blocks == Some(0) {
        return Ok((
            "p2p".to_owned(),
            peer_addr.to_owned(),
            peer_agent,
            peer_proto,
            peer_head,
            peer_lib,
        ));
    }

    let batch_size = cfg.sync_batch_size.clamp(1, DEFAULT_SYNC_BATCH_SIZE * 4);
    let mut inflight_end: u32 = 0;

    let request_next_batch = |client_state: &SavannaBlockHeaderState,
                              current_peer_head: u32,
                              verified: u64|
     -> Option<(u32, u32)> {
        let remaining = match cfg.max_blocks {
            Some(max) => {
                let rem = max.saturating_sub(verified);
                if rem == 0 {
                    return None;
                }
                u32::try_from(rem.min(u64::from(batch_size))).unwrap_or(batch_size)
            }
            None => batch_size,
        };
        let start = client_state.block_num().saturating_add(1);
        if start > current_peer_head {
            return None;
        }
        let end = start.saturating_add(remaining - 1).min(current_peer_head);
        Some((start, end))
    };

    if let Some((start, end)) = request_next_batch(state, peer_head, stats.blocks_verified) {
        client.request_sync_blocks(start, end, cfg.timeout).await?;
        inflight_end = end;
    }

    loop {
        if let Some(max) = cfg.max_blocks
            && stats.blocks_verified >= max
        {
            break;
        }

        let msg = match client.recv_message(cfg.timeout).await {
            Ok(m) => m,
            Err(P2pError::GoAway { reason, detail }) => {
                bail!("peer {peer_addr} sent go_away: {reason:?} ({detail})");
            }
            Err(e) => {
                return Err(e).with_context(|| {
                    format!(
                        "P2P recv error from {peer_addr} after {} verified blocks (head={})",
                        stats.blocks_verified,
                        state.block_num()
                    )
                });
            }
        };

        match msg {
            NetMessage::SignedBlock(block) => {
                let bnum = block.block_num();
                if bnum > peer_head {
                    peer_head = bnum;
                }
                if bnum <= state.block_num() {
                    // Already verified (duplicate broadcast or overlap); ignore cleanly.
                    continue;
                }
                if bnum > state.block_num() + 1 {
                    // Peer pushed a newer tip block before finishing an earlier gap:
                    // explicitly request the missing range so linkage stays strict.
                    let missing_start = state.block_num() + 1;
                    let missing_end = bnum.min(missing_start.saturating_add(batch_size - 1));
                    client
                        .request_sync_blocks(missing_start, missing_end, cfg.timeout)
                        .await?;
                    inflight_end = missing_end;
                    continue;
                }

                apply_and_record(state, &block, &cfg.spec, stats)?;

                if stats.blocks_verified == 1
                    || stats.blocks_verified.is_multiple_of(50)
                    || cfg.max_blocks == Some(stats.blocks_verified)
                {
                    println!(
                        "  [P2P] verified #{} producer={} qcs={} lib={} (total={})",
                        state.block_num(),
                        block.header.header.producer,
                        stats.qcs_verified,
                        state.last_final_block_num(),
                        stats.blocks_verified,
                    );
                }

                if let Some(max) = cfg.max_blocks
                    && stats.blocks_verified >= max
                {
                    break;
                }

                if state.block_num() >= inflight_end {
                    if let Some((start, end)) =
                        request_next_batch(state, peer_head, stats.blocks_verified)
                    {
                        client.request_sync_blocks(start, end, cfg.timeout).await?;
                        inflight_end = end;
                    } else {
                        // Caught up to peer_head: advertise updated head so peer enters live push.
                        client
                            .send_handshake(
                                cfg.chain_id,
                                state.last_final_block_num(),
                                current_lib_block_id(state),
                                state.block_num(),
                                state.block_id(),
                                cfg.timeout,
                            )
                            .await?;
                    }
                }
            }
            NetMessage::Handshake(hs) => {
                if hs.fork_db_head_num > peer_head {
                    peer_head = hs.fork_db_head_num;
                }
                if state.block_num() >= inflight_end
                    && let Some((start, end)) =
                        request_next_batch(state, peer_head, stats.blocks_verified)
                {
                    client.request_sync_blocks(start, end, cfg.timeout).await?;
                    inflight_end = end;
                }
            }
            NetMessage::BlockNotice { id, .. } => {
                let announced = BlockHeader::num_from_id(&id);
                if announced > peer_head {
                    peer_head = announced;
                }
                if state.block_num() >= inflight_end
                    && let Some((start, end)) =
                        request_next_batch(state, peer_head, stats.blocks_verified)
                {
                    client.request_sync_blocks(start, end, cfg.timeout).await?;
                    inflight_end = end;
                }
            }
            NetMessage::Time(tm) => {
                let _ = client.send_time_reply(&tm, cfg.timeout).await;
            }
            NetMessage::GoAway(ga) => {
                bail!(
                    "peer {peer_addr} sent go_away: {:?} ({})",
                    ga.reason,
                    ga.reason.as_str()
                );
            }
            NetMessage::ChainSize(_)
            | NetMessage::Notice(_)
            | NetMessage::Request(_)
            | NetMessage::SyncRequest(_)
            | NetMessage::PackedTransaction { .. }
            | NetMessage::Vote(_)
            | NetMessage::BlockNack { .. }
            | NetMessage::GossipBpPeers { .. }
            | NetMessage::TransactionNotice { .. } => {}
        }
    }

    Ok((
        "p2p".to_owned(),
        peer_addr.to_owned(),
        peer_agent,
        peer_proto,
        peer_head,
        peer_lib,
    ))
}

async fn run_rpc_loop(
    cfg: &LightClientConfig,
    rpc_url: &str,
    state: &mut SavannaBlockHeaderState,
    stats: &mut VerificationStats,
) -> Result<(String, String, String, u16, u32, u32)> {
    let rpc = RpcBlockClient::new(rpc_url, cfg.timeout)?;
    let info = rpc.get_info().await?;
    let peer_chain_id: Checksum256 = info
        .chain_id
        .parse()
        .with_context(|| format!("invalid chain_id '{}' from RPC get_info", info.chain_id))?;
    if peer_chain_id != cfg.chain_id {
        bail!(
            "RPC chain_id mismatch: expected {}, server reported {}",
            cfg.chain_id,
            peer_chain_id
        );
    }

    println!(
        "antelope-node light-client: RPC connected url={} server='{}' head={} lib={}",
        rpc.base_url(),
        info.server_version_string,
        info.head_block_num,
        info.last_irreversible_block_num,
    );

    let target_blocks = cfg.max_blocks.unwrap_or(u64::MAX);
    while stats.blocks_verified < target_blocks {
        let next_num = state.block_num().saturating_add(1);
        let block = match rpc.fetch_signed_block(next_num, &cfg.spec.timing).await {
            Ok(b) => b,
            Err(e) => {
                // If caught up to live head, briefly pause before retrying once.
                let latest = rpc.get_info().await.ok().map_or(0, |i| i.head_block_num);
                if next_num > latest {
                    tokio::time::sleep(Duration::from_millis(cfg.spec.timing.block_interval_ms))
                        .await;
                    continue;
                }
                return Err(e);
            }
        };
        apply_and_record(state, &block, &cfg.spec, stats)?;

        if stats.blocks_verified == 1
            || stats.blocks_verified.is_multiple_of(25)
            || stats.blocks_verified == target_blocks
        {
            println!(
                "  [RPC] verified #{} producer={} qcs={} lib={} (total={})",
                state.block_num(),
                block.header.header.producer,
                stats.qcs_verified,
                state.last_final_block_num(),
                stats.blocks_verified,
            );
        }
    }

    Ok((
        "rpc".to_owned(),
        rpc.base_url().to_owned(),
        info.server_version_string,
        0,
        info.head_block_num,
        info.last_irreversible_block_num,
    ))
}
