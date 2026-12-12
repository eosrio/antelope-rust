//! In-memory execution from Spring block 1 to the first exportable, irreversible Savanna state.

use std::sync::Arc;

use antelope_chain::{
    BlockFinalityData, SavannaChainController,
    exec::{ExecutionTier, LegacyBlockExecutor, LegacyBlockTraces},
    legacy_dpos::LegacyReplayState,
    ship::{ShipBlockDeltas, write_ship_genesis_deltas},
};
use antelope_finality::SavannaBootstrapState;
use antelope_primitives::{ChainSpec, Checksum256, SignedBlock};
use antelope_state::{ChainState, MemBackend, ReversibleLimits};
use antelope_wasm_frontend::WasmConfig;
use anyhow::{Context, Result, ensure};

use crate::genesis::{LegacySpringGenesisState, seed_legacy_genesis_chain_state};

type ReplayDb = ChainState<Arc<MemBackend>>;

struct Legacy {
    replay: LegacyReplayState,
    executor: LegacyBlockExecutor,
    db: ReplayDb,
    tier: ExecutionTier,
}

enum Phase {
    Legacy(Box<Legacy>),
    Savanna {
        controller: Box<SavannaChainController<Arc<MemBackend>>>,
        critical_height: u32,
    },
    // Moving the verified DPoS state into the proper controller consumes it. A failure
    // during that one-time handoff requires rebuilding from the validated input prefix.
    HandoffFailed,
}

pub(super) struct Engine {
    phase: Phase,
}

pub(super) struct BlockHistory {
    pub traces: LegacyBlockTraces,
    pub deltas: Option<ShipBlockDeltas>,
    pub finality_data: Option<BlockFinalityData>,
}

impl Engine {
    pub(super) fn new(
        spec: &ChainSpec,
        genesis: &LegacySpringGenesisState,
        tier: ExecutionTier,
    ) -> Result<Self> {
        let mut db =
            ChainState::with_backend(Arc::new(MemBackend::new()), ReversibleLimits::default());
        seed_legacy_genesis_chain_state(&mut db, spec, genesis)?;
        let replay = LegacyReplayState::from_genesis(
            spec.clone(),
            genesis.header.timestamp,
            genesis.spring_genesis.initial_key.clone(),
        )?;
        ensure!(
            replay.block_id() == genesis.genesis_block_id,
            "legacy genesis block ID mismatch"
        );
        let executor = LegacyBlockExecutor::new(tier, &WasmConfig::SPRING_DEFAULT, None)?;
        Ok(Self {
            phase: Phase::Legacy(Box::new(Legacy {
                replay,
                executor,
                db,
                tier,
            })),
        })
    }

    /// Accept exactly one child of the verified head. The genesis header is already in state.
    pub(super) fn apply(&mut self, block: &SignedBlock, emit_deltas: bool) -> Result<BlockHistory> {
        let parent = block.signed_header.header.previous;
        let history = match &mut self.phase {
            Phase::Legacy(legacy) => {
                ensure!(
                    parent == legacy.replay.block_id(),
                    "legacy replay block does not extend verified head"
                );
                let (next, traces, deltas) = legacy.replay.apply_block_with_history(
                    &mut legacy.db,
                    &mut legacy.executor,
                    block,
                    emit_deltas,
                )?;
                legacy
                    .db
                    .commit_irreversible_with_sync(next.last_irreversible_block_num(), false)?;
                legacy.replay = next;
                let history = BlockHistory {
                    traces,
                    deltas,
                    finality_data: None,
                };
                if !legacy.replay.is_ready_for_savanna() {
                    return Ok(history);
                }
                history
            }
            Phase::Savanna { controller, .. } => {
                ensure!(
                    parent == controller.header_state().block_id(),
                    "Savanna replay block does not extend verified head"
                );
                ensure!(
                    block.is_proper_svnn_block(),
                    "expected a proper Savanna block after the critical block"
                );
                controller.set_emit_ship_deltas(emit_deltas);
                let out = controller.apply_signed_block_with_sink_and_hints(
                    block,
                    &[],
                    None,
                    None,
                    None,
                )?;
                return Ok(BlockHistory {
                    traces: LegacyBlockTraces {
                        onblock_trace: out.onblock_trace,
                        onblock_trace_extras: out.onblock_trace_extras,
                        transaction_traces: out.transaction_traces,
                        ship_trace_extras: out.ship_trace_extras,
                        no_dup_deferred_id_active: controller
                            .features()
                            .is_activated(antelope_chain::ProtocolFeature::NoDuplicateDeferredId),
                    },
                    deltas: emit_deltas.then_some(out.ship_deltas),
                    finality_data: Some(out.finality_data),
                });
            }
            Phase::HandoffFailed => {
                anyhow::bail!("Savanna handoff failed; rebuild the replay prefix")
            }
        };
        let Phase::Legacy(legacy) = std::mem::replace(&mut self.phase, Phase::HandoffFailed) else {
            unreachable!("only legacy replay can reach the handoff")
        };
        let controller = SavannaChainController::from_legacy_transition(
            legacy.db,
            legacy.replay.into_savanna()?,
            legacy.tier,
        )?;
        self.phase = Phase::Savanna {
            controller: Box::new(controller),
            critical_height: block.block_num(),
        };
        Ok(history)
    }

    pub(super) fn genesis_deltas(&self) -> Result<Vec<u8>> {
        let Phase::Legacy(legacy) = &self.phase else {
            anyhow::bail!("genesis deltas must be captured before the handoff");
        };
        let mut bytes = Vec::new();
        write_ship_genesis_deltas(&legacy.db, &mut bytes)?;
        Ok(bytes)
    }

    pub(super) fn lib(&self) -> u32 {
        match &self.phase {
            Phase::Legacy(legacy) => legacy.replay.last_irreversible_block_num(),
            Phase::Savanna { controller, .. } => controller.committed_lib_block_num(),
            Phase::HandoffFailed => unreachable!("LIB is only read after successful execution"),
        }
    }

    pub(super) fn handoff_failed(&self) -> bool {
        matches!(self.phase, Phase::HandoffFailed)
    }

    /// Export the finalized database only. The live controller can continue admitting
    /// descendants without losing its reversible execution or finality history.
    pub(super) fn checkpoint(&self, minimum: u32) -> Result<Option<(u32, Checksum256, Vec<u8>)>> {
        let (controller, critical_height) = match &self.phase {
            Phase::Legacy(_) => return Ok(None),
            Phase::HandoffFailed => {
                anyhow::bail!("Savanna handoff failed; rebuild the replay prefix")
            }
            Phase::Savanna {
                controller,
                critical_height,
            } => (controller, *critical_height),
        };
        let height = controller.committed_lib_block_num();
        if height <= critical_height || height < minimum {
            return Ok(None);
        }

        let head = controller.header_state();
        ensure!(
            height == head.last_final_block_num(),
            "finalized execution height differs from verified Savanna LIB"
        );
        let id = if height == head.block_num() {
            head.block_id()
        } else {
            head.core().get_block_reference(height)?.block_id
        };
        let finalized = ChainState::with_backend(
            Arc::clone(controller.state().backend()),
            ReversibleLimits::default(),
        );
        let checkpoint = finalized
            .get_finalized_checkpoint_v2()?
            .context("missing finalized Savanna checkpoint")?;
        ensure!(
            checkpoint.block_num == height && checkpoint.block_id == id.0,
            "finalized database checkpoint does not match verified LIB"
        );
        let raw = finalized
            .get_block_state_raw()?
            .context("missing finalized Savanna block state")?;
        let state = SavannaBootstrapState::from_snapshot_v8_section_bytes(&raw)?;
        ensure!(
            state.header.is_proper_svnn_block()
                && state.header.block_id()? == id
                && state.block_id == id,
            "finalized block state does not match verified proper Savanna block"
        );
        let mut image = Vec::new();
        let summary = finalized.export_to_v8_snapshot_writer(&mut image)?;
        ensure!(
            summary.head_block_num == Some(height),
            "exported snapshot has the wrong height"
        );
        Ok(Some((height, id, image)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::genesis::{ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis};
    use antelope_primitives::{FcDecode, FcEncode, FcReader};

    fn alcor() -> (ChainSpec, Engine) {
        let spec =
            ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))
                .unwrap();
        let genesis =
            resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, &spec, None).unwrap();
        let engine = Engine::new(&spec, &genesis, ExecutionTier::Wasmi).unwrap();
        (spec, engine)
    }

    fn blocks() -> Vec<SignedBlock> {
        let bytes = [
            include_bytes!(
                "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
            )
            .as_slice(),
            include_bytes!(
                "../../../../core/antelope-chain/tests/fixtures/alcor_transition_blocks_34_to_86.fc"
            )
            .as_slice(),
            include_bytes!("../../tests/fixtures/alcor_genesis_blocks_87_to_100.fc").as_slice(),
        ]
        .concat();
        let mut reader = FcReader::new(&bytes);
        let mut blocks = Vec::new();
        while reader.position() < bytes.len() {
            blocks.push(SignedBlock::fc_decode(&mut reader).unwrap());
        }
        blocks
    }

    // Independently replayed with alcorexchange/alcor-chain v1.2.2-alcor-testnet.5.
    // Each digest covers all 25 snapshot sections, including code cache metadata.
    fn assert_spring_state(image: &[u8], expected: &str) {
        let summary = antelope_snapshot::summarize_snapshot(
            antelope_snapshot::SnapshotSource::Bytes(image),
            antelope_snapshot::CompareOptions {
                require_all_25_sections: true,
                strict_code_meta: true,
                ..Default::default()
            },
        )
        .unwrap();
        assert_eq!(summary.canonical_root_hash.to_string(), expected);
    }

    #[test]
    fn exports_only_finalized_execution_and_resumes_the_verified_chain() {
        let (spec, mut engine) = alcor();
        let blocks = blocks();
        assert!(engine.checkpoint(1).unwrap().is_none());
        assert!(engine.apply(&blocks[0], false).is_err()); // the genesis block is already seeded
        for block in &blocks[1..86] {
            if block.block_num() == 85 {
                assert!(engine.apply(&blocks[85], false).is_err()); // cannot skip directly to #86
            }
            engine.apply(block, false).unwrap();
            assert!(
                engine.checkpoint(1).unwrap().is_none(),
                "premature export at #{}",
                block.block_num()
            );
        }

        let mut exported = None;
        for block in &blocks[86..] {
            engine.apply(block, false).unwrap();
            assert!(engine.checkpoint(101).unwrap().is_none());
            if let Some(checkpoint) = engine.checkpoint(1).unwrap() {
                exported = Some((block.block_num(), checkpoint));
                break;
            }
        }
        let (verified_head, (height, id, image)) =
            exported.expect("proper Savanna LIB by block 100");
        assert_eq!((height, verified_head), (85, 87));
        assert_spring_state(
            &image,
            "d94594e7b57e82f8c6590ce739a0128e2bdac6ed1ee98cc653844976f7de21c5",
        );
        assert_eq!(blocks[height as usize - 1].block_id().unwrap(), id);

        let mut reloaded = ChainState::new_in_memory(ReversibleLimits::default());
        reloaded.load_from_v8_snapshot(image.as_slice()).unwrap();
        let mut resumed = SavannaChainController::from_chain_state(spec, reloaded).unwrap();
        assert_eq!(resumed.header_state().block_num(), height);
        assert_eq!(resumed.header_state().block_id(), id);
        let next_id = blocks[height as usize].block_id().unwrap();
        assert_ne!(
            resumed
                .state()
                .get_block_summary((height + 1) as u16)
                .unwrap()
                .map(|row| Checksum256(row.block_id)),
            Some(next_id),
            "snapshot must exclude reversible execution rows"
        );

        for block in &blocks[height as usize..] {
            let raw = block.to_fc_bytes().unwrap();
            resumed
                .apply_signed_block_with_sink_and_hints(block, &raw, None, None, None)
                .unwrap();
            if block.block_num() > verified_head {
                engine.apply(block, false).unwrap();
            }
        }
        let (final_height, final_id, final_image) = engine.checkpoint(1).unwrap().unwrap();
        assert_eq!(final_height, 98);
        assert_spring_state(
            &final_image,
            "4073a88f9472f1b234e510a76ecc0b365e9e789848f08c23df5649c01156beea",
        );
        let mut final_state = ChainState::new_in_memory(ReversibleLimits::default());
        final_state
            .load_from_v8_snapshot(final_image.as_slice())
            .unwrap();
        // Spring v1.2.2-alcor-testnet.5 snapshot from the same blocks.
        let limits = final_state.get_resource_limits_state().unwrap().unwrap();
        assert_eq!(limits.virtual_cpu_limit, 220_334);
        assert_eq!(limits.virtual_net_limit, 1_155_388);
        assert_eq!(final_height, resumed.header_state().last_final_block_num());
        assert_eq!(
            final_id,
            blocks[final_height as usize - 1].block_id().unwrap()
        );
        assert_eq!(
            resumed.header_state().block_id(),
            blocks.last().unwrap().block_id().unwrap()
        );
        assert_eq!(
            resumed.header_state().block_id().to_string(),
            "0000006411e07aa7636610826cf7e1e5cf0e4d03caa1155fabcb2825de7e91e5"
        );
    }
}
