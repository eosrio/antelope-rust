use super::prr050_prr051_p2p_tests::{accept_fake_peer, expect_sync_request, send_block};
use super::prr052_prr078_runtime_tests::test_config;
use super::*;
use crate::genesis::{
    ALCOR_TESTNET_LEGACY_GENESIS_JSON, resolve_legacy_spring_genesis,
    seed_legacy_genesis_chain_state,
};
use antelope_chain::{exec::LegacyBlockExecutor, legacy_dpos::LegacyReplayState};
use antelope_primitives::FcReader;
use antelope_wasm_frontend::WasmConfig;
use tokio::net::TcpListener;

fn snapshot_at_15(spec: &ChainSpec, path: &Path) -> Result<Vec<SignedBlock>> {
    let genesis = resolve_legacy_spring_genesis(ALCOR_TESTNET_LEGACY_GENESIS_JSON, spec, None)?;
    let mut source = ChainState::new_in_memory(ReversibleLimits::default());
    seed_legacy_genesis_chain_state(&mut source, spec, &genesis)?;
    let mut replay = LegacyReplayState::from_genesis(
        spec.clone(),
        genesis.header.timestamp,
        genesis.spring_genesis.initial_key,
    )?;
    let mut executor =
        LegacyBlockExecutor::new(ExecutionTier::Wasmi, &WasmConfig::SPRING_DEFAULT, None)?;
    let mut reader = FcReader::new(include_bytes!(
        "../../../../core/antelope-chain/tests/fixtures/alcor_legacy_blocks_1_to_33.fc"
    ));
    let mut blocks = Vec::new();
    while reader.remaining() != 0 {
        blocks.push(SignedBlock::fc_decode(&mut reader)?);
    }
    // Advance one past the snapshot so #15 is finalized, then discard reversible #16.
    for block in &blocks[1..=15] {
        replay = replay.apply_block(&mut source, &mut executor, block)?;
    }
    assert_eq!(replay.last_irreversible_block_num(), 15);
    source.commit_irreversible_with_sync(15, true)?;
    source.pop_reversible_block()?;
    source.export_to_v8_snapshot_writer(&mut fs::File::create(path)?)?;
    Ok(blocks)
}

async fn sync_from_peer(
    node: &NodeRuntimeHandle,
    listener: &TcpListener,
    chain_id: Checksum256,
    blocks: &[SignedBlock],
    start: u32,
    end: u32,
) -> Result<()> {
    let (mut peer, handshake) = accept_fake_peer(listener, chain_id, end - start + 1).await;
    assert_eq!(handshake.fork_db_head_num, start - 1);
    assert_eq!(
        handshake.fork_db_head_id,
        blocks[start as usize - 2].block_id()?
    );
    assert_eq!(expect_sync_request(&mut peer).await, (start, end));
    for block in &blocks[start as usize - 1..end as usize] {
        send_block(&mut peer, &block.to_fc_bytes()?).await?;
    }
    let head = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            let head = node.head_state().await?;
            if head.block_num >= end {
                return Ok::<_, anyhow::Error>(head);
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await??;
    assert_eq!(head.block_num, end);
    assert_eq!(head.block_id, blocks[end as usize - 1].block_id()?);
    assert_eq!(head.last_irreversible_block_num, end - 1);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn legacy_snapshot_sync_rejects_invalid_successors_and_resumes_reversible_head() -> Result<()>
{
    let tmp = tempfile::tempdir()?;
    let snapshot = tmp.path().join("legacy.bin");
    let spec = ChainSpec::from_toml_str(include_str!("../../../../../specs/alcor-testnet.toml"))?;
    let blocks = snapshot_at_15(&spec, &snapshot)?;
    let mut cfg = test_config(tmp.path().join("node"), ReplayBackendKind::Redb);
    cfg.chain_id = spec.network.chain_id;
    cfg.spec = spec;
    cfg.snapshot = Some(snapshot.display().to_string());
    cfg.http_listen = Some("127.0.0.1:0".parse()?);
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.p2p_peers = vec![listener.local_addr()?.to_string()];
    let node = NodeRuntime::start(cfg.clone()).await?;
    assert!(matches!(
        node.boot_mode(),
        BootMode::Snapshot { block_num: 15 }
    ));
    assert!(node.pause_production().await.is_err());
    sync_from_peer(&node, &listener, cfg.chain_id, &blocks, 16, 25).await?;
    let before = node.head_state().await?;
    let base = format!("http://{}/v1/chain", node.http_local_addr().unwrap());
    let client = Client::new();
    let info: serde_json::Value = client
        .get(format!("{base}/get_info"))
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    assert_eq!(info["head_block_id"], before.block_id.to_string());
    assert_eq!(info["last_irreversible_block_num"], 24);
    for n in [24, 25] {
        let block: serde_json::Value = client
            .post(format!("{base}/get_block"))
            .json(&serde_json::json!({"block_num_or_id": n.to_string()}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;
        assert_eq!(block["id"], blocks[n - 1].block_id()?.to_string());
    }
    let committed = node.committed_lib_block_num();
    assert_eq!(committed, 24);
    let log_tip = node.block_log_last_block_num();
    assert_eq!(log_tip, 24);
    let exported = node
        .export_snapshot_now(Some(tmp.path().join("tip.bin")))
        .await?;
    assert_eq!(exported.block_id, before.block_id);
    let mut copy = ChainState::new_in_memory(ReversibleLimits::default());
    copy.load_from_v8_snapshot(SnapshotInput::Path(&exported.path))?;
    assert_eq!(
        LegacyReplayState::from_chain_state(cfg.spec.clone(), &mut copy)?.block_id(),
        before.block_id
    );

    // The signature isn't part of the block ID. Rejecting this copy must not poison
    // deduplication or persist it in place of the real #26 on the next sync.
    let mut forged = blocks[25].clone();
    forged.signed_header.producer_signature = blocks[24].signed_header.producer_signature.clone();
    assert_eq!(forged.block_id()?, blocks[25].block_id()?);
    let mut unlinked = blocks[25].clone();
    unlinked.signed_header.header.previous.0[31] ^= 1;
    for invalid in [forged, unlinked] {
        assert!(node.apply_raw_block(invalid.to_fc_bytes()?).await.is_err());
        assert_eq!(node.head_state().await?, before);
        assert_eq!(node.committed_lib_block_num(), committed);
        assert_eq!(node.block_log_last_block_num(), log_tip);
    }
    node.shutdown();
    node.wait_stopped().await?;

    fs::remove_file(snapshot)?;
    cfg.snapshot = None;
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    cfg.p2p_peers = vec![listener.local_addr()?.to_string()];
    let chain_id = cfg.chain_id;
    let node = NodeRuntime::start(cfg).await?;
    assert!(matches!(
        node.boot_mode(),
        BootMode::Resumed {
            checkpoint_block_num: 24,
            replayed_fork_db_blocks: 1,
            ..
        }
    ));
    assert_eq!(node.head_state().await?, before);
    assert_eq!(node.committed_lib_block_num(), 24);
    sync_from_peer(&node, &listener, chain_id, &blocks, 26, 33).await?;
    node.shutdown();
    node.wait_stopped().await?;
    Ok(())
}
