//! Replay original Spring genesis through a finalized proper Savanna block. Consensus
//! and the ordinary writer agree on the checkpoint ID before the writer consumes its tail.

pub(crate) mod archive;
mod engine;
mod peers;

use crate::{
    block_log::{BlockLog, BlockLogConfig},
    config::NodeStorageConfig,
    genesis::LegacySpringGenesisState,
    node_runtime::NodeRuntimeConfig,
};
use antelope_primitives::{
    Checksum256, FcDecode, FcEncode, SignedBlock, SignedBlockHeader, WireSignature,
};
use anyhow::{Context, Result, ensure};
use archive::GenesisReplayArchive;
use std::path::Path;
use tempfile::TempDir;

pub(crate) struct ReplayTail {
    // Own the temporary directory for as long as its files are open.
    journal: BlockLog,
    _dir: TempDir,
    pub archive: Option<GenesisReplayArchive>,
}

impl ReplayTail {
    pub fn last(&self) -> u32 {
        self.journal
            .last_block_num()
            .unwrap_or(0)
            .max(self.archive.as_ref().map_or(0, |a| a.last_block_num()))
    }

    pub fn read(&self, height: u32) -> Result<Vec<u8>> {
        if let Some(raw) = self.journal.get_raw_block_by_num(height)? {
            return Ok(raw);
        }
        self.archive
            .as_ref()
            .context("missing genesis replay tail")?
            .read_raw(height)
    }
}

pub(crate) struct Prepared {
    pub height: u32,
    pub id: Checksum256,
    pub snapshot: Vec<u8>,
    pub tail: ReplayTail,
}

impl Prepared {
    /// The normal writer must be able to serve every finalized block from the node's
    /// history before its corresponding database checkpoint can become durable.
    pub fn publish_prefix(&self, dir: &Path, cfg: BlockLogConfig) -> Result<()> {
        let mut out = BlockLog::open_with_config(dir, cfg)?;
        if let Some(first) = out.first_block_num() {
            ensure!(
                first == 1,
                "existing genesis output history starts at #{first}, expected #1"
            );
        }
        for height in 1..=self.height {
            let raw = self.tail.read(height)?;
            if let Some(stored) = out.get_raw_block_by_num(height)? {
                ensure!(
                    stored == raw,
                    "existing block history disagrees with genesis replay at #{height}"
                );
            } else {
                let block = SignedBlock::from_fc_bytes_exact(&raw, "genesis replay block")?;
                out.append_raw_with_sync(height, block.block_id()?, &raw, false)?;
            }
        }
        out.sync_all()?;
        Ok(())
    }
}

pub(crate) fn open_archive(
    storage: &NodeStorageConfig,
    genesis: &LegacySpringGenesisState,
) -> Result<Option<GenesisReplayArchive>> {
    storage
        .genesis_archive_source()?
        .map(|p| {
            GenesisReplayArchive::open(p, storage.blocks_spring_retained_dir.as_deref(), genesis)
        })
        .transpose()
}

pub(crate) async fn prepare(
    cfg: &NodeRuntimeConfig,
    storage: &NodeStorageConfig,
    genesis: LegacySpringGenesisState,
    archive: Option<GenesisReplayArchive>,
) -> Result<Prepared> {
    let rt = tokio::runtime::Handle::current();
    let (done, result) = tokio::sync::oneshot::channel();
    let cfg = cfg.clone();
    let minimum = storage.blocks_hybrid_cutoff_block.unwrap_or(1);
    let require_tls = storage.genesis_peer_requires_tls;
    // WASM execution uses the same stack sizing as the ordinary chain writer.
    std::thread::Builder::new()
        .name("genesis-replay".into())
        .stack_size(crate::exec_stack::execution_thread_stack_bytes_for(None))
        .spawn(move || {
            let replay = rt.block_on(replay(&cfg, &genesis, archive, minimum, require_tls, &done));
            let _ = done.send(replay);
        })
        .context("starting genesis execution thread")?;
    result.await.context("genesis replay thread exited")?
}

async fn replay(
    cfg: &NodeRuntimeConfig,
    genesis: &LegacySpringGenesisState,
    archive: Option<GenesisReplayArchive>,
    minimum: u32,
    require_tls: bool,
    done: &tokio::sync::oneshot::Sender<Result<Prepared>>,
) -> Result<Prepared> {
    let dir = tempfile::tempdir()?;
    let mut journal = BlockLog::open(dir.path())?;
    let raw_genesis = SignedBlock {
        signed_header: SignedBlockHeader {
            header: genesis.header.clone(),
            producer_signature: WireSignature::K1([0; 65]),
        },
        transactions: vec![],
        block_extensions: vec![],
    }
    .to_fc_bytes()?;
    let mut parent = genesis.genesis_block_id;
    journal.append_raw_with_sync(1, parent, &raw_genesis, false)?;
    let mut engine = engine::Engine::new(&cfg.spec, genesis, cfg.engine)?;
    let mut peers = None;
    let mut height = 2u32;
    loop {
        ensure!(!done.is_closed(), "genesis replay cancelled");
        let (bytes, id) = if let Some(a) = archive.as_ref().filter(|a| height <= a.last_block_num())
        {
            let raw = a.read_raw(height)?;
            let id = verify(&mut engine, &raw, height, parent)
                .with_context(|| format!("executing archived block #{height}"))?;
            (raw, id)
        } else {
            ensure!(
                !require_tls,
                "encrypted-only genesis P2P is unavailable; supply a read-only Spring block log"
            );
            let peer =
                match &mut peers {
                    Some(peer) => peer,
                    None => peers.insert(peers::PeerBlocks::new(cfg).with_context(|| {
                        format!("no source for genesis replay at block #{height}")
                    })?),
                };
            let raw = peer.next(height, parent).await?;
            match verify(&mut engine, &raw, height, parent) {
                Ok(id) => (raw, id),
                Err(err) => {
                    tracing::warn!(peer=?peer.current_peer(), height, error=%err, "peer block rejected during genesis replay");
                    peer.reject_current();
                    continue;
                }
            }
        };
        journal.append_raw_with_sync(height, id, &bytes, false)?;
        if let Some((lib, id, snapshot)) = engine.checkpoint(minimum)? {
            tracing::info!(height, lib, %id, "verified genesis replay handoff");
            return Ok(Prepared {
                height: lib,
                id,
                snapshot,
                tail: ReplayTail {
                    journal,
                    _dir: dir,
                    archive,
                },
            });
        }
        if height.is_multiple_of(1000) {
            tracing::info!(height, %id, "replaying genesis");
        }
        parent = id;
        height = height
            .checked_add(1)
            .context("genesis replay height overflow")?;
    }
}

fn verify(
    engine: &mut engine::Engine,
    bytes: &[u8],
    height: u32,
    parent: Checksum256,
) -> Result<Checksum256> {
    let block = SignedBlock::from_fc_bytes_exact(bytes, "genesis replay block")?;
    ensure!(
        block.block_num() == height && block.signed_header.header.previous == parent,
        "unlinked block at #{height}"
    );
    let id = block.block_id()?;
    engine.apply(&block)?;
    Ok(id)
}
