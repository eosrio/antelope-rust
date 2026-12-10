//! End-to-end adversarial integration suite for Track P5 Phase 1 `[ha_mesh]`:
//! - Encrypted pinned-Ed25519 + ephemeral-X25519 mesh between `2` producers + `1` witness
//! - `HA-01` zero-split-brain lease exclusivity & minority self-fencing
//! - `HA-03` synchronous quorum-ACK `safety.dat` (`SB-04`) replication & fail-closed voting
//! - `GET /v1/ha/status`, `POST /v1/ha/handoff`, witness config loader, and Prometheus `antelope_ha_*`
//!
//! Zero `unsafe` code throughout.

use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::sync::Arc;
use std::time::Duration;

use antelope_crypto::{
    BlsPublicKey, BlsSignature, MeshIdentitySecret, PrivateKey, bls_public_key_from_secret,
    bls_secret_key_from_seed, bls_sign, bls_verify, savanna_weak_digest, split_bls_secret_key,
};
use antelope_finality::{
    BlockRef, BlsSecretKey, FileSafetyStore, FinalityError, FinalizerAuthority, FinalizerPolicy,
    FinalizerSafetyInfo, FinalizerVoteSigner, NextHeaderBuildInput, SafetyStore,
    SavannaBlockHeaderState, VoteDecision, decide_vote_for_core,
};
use antelope_node::config::{NodeConfigFile, RunCliOverrides, resolve_run_options};
use antelope_node::ha_mesh::witness::load_witness_config_file;
use antelope_node::ha_mesh::{
    CosignRejectReason, FsiSyncMode, HaBlockIngest, HaChainTiming, HaHandoffRequest,
    HaIngestFuture, HaMeshConfig, HaMeshHandle, HaMeshPeerConfig, HaMeshService, HaMetricsSnapshot,
    HaNodeRole, HaRoleEvent, HaRoleState, HaSafetyStore, HaValidatedBlockIndex, ManualClock,
    MonotonicClock,
};
use antelope_primitives::{
    BlockHeader, BlockSigningAuthority, BlockSigningAuthorityV0, BlockSlot, Checksum256, FcEncode,
    FinalityExtension, HeaderExtension, KeyWeight, Name, ProducerAuthority,
    ProducerAuthoritySchedule, TimingSpec,
};
use tokio::net::TcpListener;

/// Standard 500 ms Antelope block timing (epoch 2000-01-01T00:00:00Z).
const ANTELOPE_500MS_TIMING: HaChainTiming = HaChainTiming {
    block_timestamp_epoch_ms: 946_684_800_000,
    block_interval_ms: 500,
};

async fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind ephemeral port")
        .local_addr()
        .expect("local addr")
        .port()
}

#[test]
fn parses_ha_mesh_toml_in_node_config_and_witness_config() {
    let tmp = tempfile::tempdir().unwrap();
    let pk1 = MeshIdentitySecret::generate()
        .unwrap()
        .public_key()
        .to_prefixed_hex();
    let pk2 = MeshIdentitySecret::generate()
        .unwrap()
        .public_key()
        .to_prefixed_hex();

    let node_toml = format!(
        r#"
[chain]
spec = "specs/alcor-testnet.toml"

[ha_mesh]
enabled = true
cluster_id = "alcor-ha-test"
node_id = "prod-1"
role = "producer"
listen = "127.0.0.1:19443"
identity_key_file = "keys/mesh.key"
state_file = "data/ha_state.dat"
priority = 10
heartbeat_interval_ms = 100
lease_ttl_ms = 600
election_timeout_ms = 800
fsi_sync_mode = "quorum"
fsi_sync_timeout_ms = 120
allow_non_durable_state = true

[[ha_mesh.peers]]
id = "prod-2"
address = "127.0.0.1:19444"
public_key = "{pk1}"
role = "producer"

[[ha_mesh.peers]]
id = "witness-1"
address = "127.0.0.1:19445"
public_key = "{pk2}"
role = "witness"
"#
    );

    let cfg = NodeConfigFile::from_toml_str(&node_toml).expect("parse node config with [ha_mesh]");
    let resolved = resolve_run_options(Some(cfg), RunCliOverrides::default()).expect("resolve");
    let ha = resolved.ha_mesh.expect("ha_mesh enabled");
    assert_eq!(ha.node_id, "prod-1");
    assert_eq!(ha.quorum_size(), 2);
    assert_eq!(ha.total_nodes(), 3);
    assert_eq!(ha.fsi_sync_mode, FsiSyncMode::Quorum);

    // Witness standalone config loader accepts `[ha_mesh]` table verbatim.
    let witness_path = tmp.path().join("witness.toml");
    fs::write(
        &witness_path,
        node_toml.replace("role = \"producer\"\nlisten", "role = \"witness\"\nlisten"),
    )
    .unwrap();
    let wcfg = load_witness_config_file(&witness_path).expect("load witness config");
    assert_eq!(wcfg.role, HaNodeRole::Witness);
    assert_eq!(wcfg.peers.len(), 2);
}

#[test]
fn rejects_unsafe_ha_mesh_timing_where_election_overlaps_lease() {
    let pk = MeshIdentitySecret::generate()
        .unwrap()
        .public_key()
        .to_prefixed_hex();
    let bad = HaMeshConfig {
        enabled: true,
        cluster_id: "bad-timing".to_owned(),
        node_id: "prod-1".to_owned(),
        role: HaNodeRole::Producer,
        listen: "127.0.0.1:0".to_owned(),
        identity_key_file: "k".into(),
        state_file: "s".into(),
        safety_mirror_file: None,
        priority: 10,
        heartbeat_interval_ms: 150,
        lease_ttl_ms: 1_200,
        election_timeout_ms: 1_000, // INVALID: shorter than lease_ttl_ms + heartbeat!
        lease_safety_margin_ms: None,
        max_clock_drift_ppm: 1_000,
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 120,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
        threshold_bls_share_file: None,
        threshold_sign_timeout_ms: 120,
        threshold_cosign_wait_ms: None,
        chain_timing: None,
        max_future_vote_ms: 5_000,
        peers: vec![HaMeshPeerConfig {
            id: "prod-2".to_owned(),
            address: "127.0.0.1:19444".to_owned(),
            public_key: pk,
            role: HaNodeRole::Producer,
        }],
    };
    let err = bad.validate().unwrap_err();
    assert!(
        err.to_string().contains("election_timeout_ms"),
        "unexpected error: {err}"
    );
}

/// Failure-only bound of every wait in the manual-clock test below: it only turns a hang into
/// a failure, no step relies on it for synchronization.
const MANUAL_MESH_WAIT: Duration = Duration::from_secs(60);

/// Consumes role events until one matches `pred` (failure-only bound).
async fn wait_role_event(
    events: &mut tokio::sync::mpsc::UnboundedReceiver<HaRoleEvent>,
    what: &str,
    pred: impl Fn(&HaRoleEvent) -> bool,
) -> HaRoleEvent {
    let mut skipped = Vec::new();
    tokio::time::timeout(MANUAL_MESH_WAIT, async {
        loop {
            let ev = events.recv().await.expect("role event channel open");
            if pred(&ev) {
                return ev;
            }
            skipped.push(ev);
        }
    })
    .await
    .unwrap_or_else(|_| panic!("no {what}; skipped events: {skipped:?}"))
}

/// Waits until the state `handle` publishes after a quorum-loop step satisfies `pred`.
async fn wait_ha_snapshot(
    handle: &HaMeshHandle,
    what: &str,
    pred: impl Fn(&HaMetricsSnapshot) -> bool,
) {
    let mut changes = handle.state_changes();
    tokio::time::timeout(MANUAL_MESH_WAIT, changes.wait_for(|s| pred(s)))
        .await
        .unwrap_or_else(|_| panic!("no progress while waiting for {what}"))
        .expect("ha_mesh running");
}

/// `HA-01` / `HA-03` / `SB-04` over the live encrypted TCP mesh: quorum `safety.dat`
/// replication, a coordinated handoff that keeps the slot watermark, and self-fencing once
/// quorum is lost. Lease and election timing run on one shared `ManualClock` and every step
/// waits on a role event or a published state change, so a loaded host can slow the test but
/// not change its outcome. The earlier wall-clock version raced its 250 ms lease against the
/// persist, and the first election against the 500 ms reconnect delay of `prod-a`'s dials
/// (`prod-b` could legitimately win epoch 1: priority is a campaign backoff, not a guarantee).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn quorum_fsi_replication_fails_closed_when_quorum_lost_and_recovers_on_failover() {
    const LEASE_TTL_MS: u64 = 250;
    const ELECTION_TIMEOUT_MS: u64 = 350;
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port().await, free_port().await, free_port().await];
    let ids = ["prod-a", "prod-b", "witness-c"];
    let roles = [
        HaNodeRole::Producer,
        HaNodeRole::Producer,
        HaNodeRole::Witness,
    ];
    let prios = [10u32, 20, 100];
    // Election timeout including the priority backoff (`2 * priority`).
    let effective_timeout = |idx: usize| ELECTION_TIMEOUT_MS + 2 * u64::from(prios[idx]);

    let mut pubs = Vec::new();
    let mut keys = Vec::new();
    for id in ids {
        let sk = MeshIdentitySecret::generate().unwrap();
        let path = tmp.path().join(format!("{id}.key"));
        fs::write(&path, sk.to_prefixed_hex()).unwrap();
        pubs.push(sk.public_key().to_prefixed_hex());
        keys.push(path);
    }

    let make_cfg = |idx: usize| HaMeshConfig {
        enabled: true,
        cluster_id: "adversarial-sb04".to_owned(),
        node_id: ids[idx].to_owned(),
        role: roles[idx],
        listen: format!("127.0.0.1:{}", ports[idx]),
        identity_key_file: keys[idx].clone(),
        state_file: tmp.path().join(format!("{}_ha.dat", ids[idx])),
        safety_mirror_file: Some(tmp.path().join(format!("{}_safety.dat", ids[idx]))),
        priority: prios[idx],
        heartbeat_interval_ms: 50,
        lease_ttl_ms: LEASE_TTL_MS,
        election_timeout_ms: ELECTION_TIMEOUT_MS,
        lease_safety_margin_ms: None,
        max_clock_drift_ppm: 1_000,
        fsi_sync_mode: FsiSyncMode::Quorum,
        // The writer-side wait is real time; the quorum waiter runs on the frozen manual
        // clock, so only the failure bounds below may end a wait.
        fsi_sync_timeout_ms: 3_600_000,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
        threshold_bls_share_file: None,
        threshold_sign_timeout_ms: 120,
        threshold_cosign_wait_ms: None,
        chain_timing: None,
        max_future_vote_ms: 5_000,
        peers: (0..3)
            .filter(|&j| j != idx)
            .map(|j| HaMeshPeerConfig {
                id: ids[j].to_owned(),
                // Only the primary (smaller-id) side dials: a `:0` address suppresses the
                // larger-id fallback dialer, so each pair has exactly one link and no late
                // fallback dial can replace it while the clock is frozen.
                address: if ids[idx] < ids[j] {
                    format!("127.0.0.1:{}", ports[j])
                } else {
                    "127.0.0.1:0".to_owned()
                },
                public_key: pubs[j].clone(),
                role: roles[j],
            })
            .collect(),
    };

    // Start each node after the nodes it dials (`witness-c` is dialed by both producers,
    // `prod-b` by `prod-a`), so every primary dial finds a live listener.
    let clock = ManualClock::new(1_000_000);
    let mut started: Vec<Option<_>> = (0..3).map(|_| None).collect();
    for idx in (0..3).rev() {
        let sf = FileSafetyStore::open_without_dir_sync_for_dev(
            tmp.path().join(format!("{}_safety.dat", ids[idx])),
        )
        .unwrap();
        started[idx] = Some(
            HaMeshService::start_with_clock(make_cfg(idx), sf, Arc::new(clock.clone()))
                .await
                .unwrap(),
        );
    }
    let (handles, mut events): (Vec<HaMeshHandle>, Vec<_>) =
        started.into_iter().map(Option::unwrap).unzip();
    for h in &handles {
        wait_ha_snapshot(h, "full three-node mesh connectivity", |s| {
            s.connected_voting_nodes == 3
        })
        .await;
    }

    // 1. Elect prod-a deterministically: its effective timeout (370 ms) expires while prod-b's
    //    (390 ms) has not, and the clock then stays frozen.
    assert!(effective_timeout(0) < effective_timeout(1));
    clock.advance(effective_timeout(0));
    for h in &handles {
        h.force_tick().await.expect("ha_mesh running");
    }
    wait_role_event(&mut events[0], "prod-a Promoted at epoch 1", |e| {
        *e == HaRoleEvent::Promoted { epoch: 1 }
    })
    .await;
    let sa = handles[0].status().await.unwrap();
    assert_eq!(
        sa.state,
        HaRoleState::Active,
        "prod-a should win initial Active lease"
    );
    assert!(sa.signing_allowed);

    // 2. Persist a vote watermark at slot 1000 under quorum -> succeeds and replicates to prod-b
    //    and the witness (the lease cannot expire on the frozen clock).
    let mut sk = [0u8; 32];
    sk[0] = 42;
    let pk = bls_public_key_from_secret(&sk).unwrap();
    let mk_fsi = |slot: u32| {
        let mut id = [0u8; 32];
        id[0..4].copy_from_slice(&slot.to_be_bytes());
        let br = BlockRef::new(
            Checksum256::from_bytes(id),
            BlockSlot::new(slot),
            Checksum256::ZERO,
            1,
            0,
        );
        FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        }
    };

    let mut store_a = handles[0].safety_store();
    let fsi_1000 = mk_fsi(1000);
    tokio::time::timeout(
        MANUAL_MESH_WAIT,
        tokio::task::spawn_blocking(move || store_a.persist_before_vote(&pk, &fsi_1000)),
    )
    .await
    .expect("quorum persist hung")
    .unwrap()
    .expect("quorum vote persist at slot 1000 must succeed");
    // One remote ACK satisfies the quorum: wait for prod-b's own copy.
    wait_role_event(&mut events[1], "prod-b SafetyUpdated", |e| {
        matches!(e, HaRoleEvent::SafetyUpdated { .. })
    })
    .await;

    // 3. Coordinate handoff from prod-a -> prod-b and confirm prod-b inherits slot 1000 watermark!
    let resp = handles[0]
        .request_handoff(HaHandoffRequest {
            target: "prod-b".to_owned(),
            min_quiet_seconds: 0,
        })
        .await
        .unwrap();
    assert!(resp.accepted);
    wait_role_event(&mut events[0], "prod-a HandoffDrainRequested", |e| {
        matches!(e, HaRoleEvent::HandoffDrainRequested { target_id, .. } if target_id == "prod-b")
    })
    .await;
    handles[0].complete_handoff_drain().await.unwrap();
    wait_role_event(&mut events[1], "prod-b Promoted at epoch 2", |e| {
        *e == HaRoleEvent::Promoted { epoch: 2 }
    })
    .await;
    let sb = handles[1].status().await.unwrap();
    assert_eq!(
        sb.state,
        HaRoleState::Active,
        "prod-b must acquire Active lease on handoff"
    );
    assert!(sb.signing_allowed);

    // prod-b MUST reject a duplicate/regressing vote at slot 1000 (SB-04 preserved across handoff!)
    let mut store_b = handles[1].safety_store();
    let dup_1000 = mk_fsi(1000);
    let dup_res = tokio::task::spawn_blocking(move || store_b.persist_before_vote(&pk, &dup_1000))
        .await
        .unwrap();
    assert!(
        dup_res.is_err(),
        "promoted standby MUST reject equivocation at slot 1000 inherited from old primary"
    );

    // 4. Kill BOTH prod-a and witness-c so prod-b loses quorum. Once prod-b has processed both
    //    disconnects no late heartbeat ACK can renew its lease; the clock then moves past the
    //    lease: prod-b MUST self-fence AND refuse slot 1001!
    handles[0].shutdown();
    handles[2].shutdown();
    for idx in [0, 2] {
        tokio::time::timeout(MANUAL_MESH_WAIT, handles[idx].wait_stopped())
            .await
            .unwrap_or_else(|_| panic!("{} quorum loop must stop after shutdown", ids[idx]));
    }
    wait_ha_snapshot(&handles[1], "prod-b drops prod-a and witness-c", |s| {
        s.connected_voting_nodes == 1
    })
    .await;
    clock.advance(LEASE_TTL_MS);
    handles[1].force_tick().await.expect("ha_mesh running");
    wait_role_event(&mut events[1], "prod-b self-fences on lease expiry", |e| {
        matches!(
            e,
            HaRoleEvent::SteppedDown {
                new_state: HaRoleState::Fenced,
                ..
            }
        )
    })
    .await;

    let sb_fenced = handles[1].status().await.unwrap();
    assert!(
        !sb_fenced.signing_allowed,
        "isolated prod-b MUST self-fence after losing quorum"
    );
    let mut store_b2 = handles[1].safety_store();
    let fsi_1001 = mk_fsi(1001);
    let fenced_res =
        tokio::task::spawn_blocking(move || store_b2.persist_before_vote(&pk, &fsi_1001))
            .await
            .unwrap();
    assert!(
        fenced_res.is_err(),
        "fenced producer MUST refuse BLS vote persistence when quorum is lost"
    );

    handles[1].shutdown();
}

#[tokio::test]
async fn phase2_threshold_bls_2_of_3_dvt_signs_spring_exact_votes_blocks_equivocation_and_survives_node_loss()
 {
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port().await, free_port().await, free_port().await];
    let ids = ["dvt-prod-1", "dvt-prod-2", "dvt-witness-3"];
    let roles = [
        HaNodeRole::Producer,
        HaNodeRole::Producer,
        HaNodeRole::Witness,
    ];
    let prios = [10u32, 20, 100];

    // Split an existing Spring BLS12-381 key into 2-of-3 Feldman shares (NO node holds master_sk!).
    let master_sk = bls_secret_key_from_seed(&[0x77; 32]).unwrap();
    let group_pk = bls_public_key_from_secret(&master_sk).unwrap();
    let shares = split_bls_secret_key(&master_sk, 2, 3).unwrap();

    let mut pubs = Vec::new();
    let mut id_keys = Vec::new();
    let mut share_files = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sk = MeshIdentitySecret::generate().unwrap();
        let kp = tmp.path().join(format!("{id}.key"));
        fs::write(&kp, sk.to_prefixed_hex()).unwrap();
        pubs.push(sk.public_key().to_prefixed_hex());
        id_keys.push(kp);

        let sp = tmp.path().join(format!("share-{}.json", i + 1));
        fs::write(&sp, shares[i].to_json_pretty().unwrap()).unwrap();
        share_files.push(sp);
    }

    let make_cfg = |idx: usize| HaMeshConfig {
        enabled: true,
        cluster_id: "dvt-2of3-alcor".to_owned(),
        node_id: ids[idx].to_owned(),
        role: roles[idx],
        listen: format!("127.0.0.1:{}", ports[idx]),
        identity_key_file: id_keys[idx].clone(),
        state_file: tmp.path().join(format!("{}_ha.dat", ids[idx])),
        safety_mirror_file: Some(tmp.path().join(format!("{}_safety.dat", ids[idx]))),
        priority: prios[idx],
        heartbeat_interval_ms: 50,
        lease_ttl_ms: 250,
        election_timeout_ms: 350,
        lease_safety_margin_ms: None,
        max_clock_drift_ppm: 1_000,
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 200,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
        threshold_bls_share_file: Some(share_files[idx].clone()),
        threshold_sign_timeout_ms: 600,
        threshold_cosign_wait_ms: Some(150),
        chain_timing: Some(ANTELOPE_500MS_TIMING),
        max_future_vote_ms: 5_000,
        peers: (0..3)
            .filter(|&j| j != idx)
            .map(|j| HaMeshPeerConfig {
                id: ids[j].to_owned(),
                address: format!("127.0.0.1:{}", ports[j]),
                public_key: pubs[j].clone(),
                role: roles[j],
            })
            .collect(),
    };

    // Validated header states: genesis G (slot 100), X1 (101), the conflicting F1 (101), X2
    // (102, child of X1), the conflicting W3 (103, child of X1) and X4 (104, child of X2). The
    // cosigners' wall clock sits at slot 105, so all of them are recent.
    let g = test_genesis();
    let x1 = test_child(&g, 101, 0);
    let f1 = test_child(&g, 101, 0xF1);
    let x2 = test_child(&x1, 102, 0);
    let w3 = test_child(&x1, 103, 0);
    let x4 = test_child(&x2, 104, 0);
    let wall = ManualClock::new(ANTELOPE_500MS_TIMING.slot_unix_ms(BlockSlot::new(105)));

    let mut handles = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sf = FileSafetyStore::open_without_dir_sync_for_dev(
            tmp.path().join(format!("{id}_safety.dat")),
        )
        .unwrap();
        let (h, _rx) = HaMeshService::start_with_clocks(
            make_cfg(i),
            sf,
            Arc::new(MonotonicClock),
            Arc::new(wall.clone()),
        )
        .await
        .unwrap();
        handles.push(h);
    }

    // 1. Wait for dvt-prod-1 to become Active; witness-3 NEVER has a threshold_signer (cosigner only!).
    assert!(handles[0].threshold_signer().is_some());
    assert!(handles[1].threshold_signer().is_some());
    assert!(handles[2].threshold_signer().is_none());
    // PRR-068 Stage B: the standby producer validates, the witness cannot.
    assert!(handles[1].validated_block_index().is_some());
    assert!(handles[2].validated_block_index().is_none());

    let mut active = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st = handles[0].status().await.unwrap();
        if st.state == HaRoleState::Active && st.signing_allowed {
            assert!(st.threshold_bls_enabled);
            assert_eq!(st.threshold_share_index, Some(1));
            assert!(st.threshold_validating_cosigner);
            // PRR-068: 2P+1W at t = 2 is crash tolerant, not compromise tolerant.
            assert!(!st.threshold_compromise_tolerant);
            assert_eq!(st.threshold_crash_tolerance, Some(1));
            active = true;
            break;
        }
    }
    assert!(active, "dvt-prod-1 should win Active lease");
    assert!(
        !handles[2]
            .status()
            .await
            .unwrap()
            .threshold_validating_cosigner
    );

    // The standby producer validated these blocks itself (its chain writer feeds the index).
    let prod2_index = handles[1].validated_block_index().unwrap();
    for hs in [&g, &x1, &f1, &x2, &w3] {
        prod2_index.insert(Arc::clone(hs));
    }

    // 2. Sign STRONG vote on X1 over encrypted [ha_mesh] -> matches single-key Spring BLS bit-for-bit!
    let signer1 = handles[0].threshold_signer().unwrap();
    let sig_x1 = threshold_sign(&signer1, &x1, true, 101)
        .await
        .expect("2-of-3 strong vote on X1 must succeed");
    let x1_digest = x1.strong_digest();
    assert_eq!(
        sig_x1,
        bls_sign(&master_sk, x1_digest.as_bytes()).unwrap(),
        "2-of-3 threshold strong signature MUST match single-key Spring BLS bit-for-bit"
    );
    bls_verify(&group_pk, x1_digest.as_bytes(), &sig_x1).unwrap();

    // Wait briefly so BOTH remote cosigners (prod-2 and witness-3) finish persisting slot 101.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. HA-04 BYZANTINE EQUIVOCATION ATTACK: a compromised dvt-prod-1 asks for a vote on the
    //    competing F1 at the SAME slot 101. dvt-prod-2 (own vote decision on its own record)
    //    and dvt-witness-3 (SB-04 on the proposed record) both refuse a second share.
    assert!(
        threshold_sign(&signer1, &f1, true, 101).await.is_err(),
        "HA-04 VIOLATION: cosigners MUST refuse same-slot equivocation"
    );

    // 4. Kill dvt-witness-3 (1 node down): {prod-1, prod-2} still sign. prod-2 validates each
    //    block and decides the vote itself: strong on X2 (extends X1), weak on W3 (conflicts
    //    with X2, which it voted).
    handles[2].shutdown();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let sig_x2 = threshold_sign(&signer1, &x2, true, 102)
        .await
        .expect("2-of-3 strong vote on X2 must succeed with witness down");
    bls_verify(&group_pk, x2.strong_digest().as_bytes(), &sig_x2).unwrap();
    assert!(
        threshold_sign(&signer1, &w3, true, 103).await.is_err(),
        "prod-2's own decision on the conflicting W3 is weak, never strong"
    );
    let sig_w3 = threshold_sign(&signer1, &w3, false, 103)
        .await
        .expect("2-of-3 weak vote on W3 must succeed with witness down");
    let weak_bytes = savanna_weak_digest(&w3.strong_digest());
    assert_eq!(sig_w3, bls_sign(&master_sk, &weak_bytes).unwrap());
    bls_verify(&group_pk, &weak_bytes, &sig_w3).unwrap();
    let prod2_record = handles[1]
        .safety_store()
        .load(&group_pk)
        .unwrap()
        .expect("prod-2 persisted its own record");
    assert_eq!(prod2_record.last_vote, Some(w3.make_block_ref()));
    assert_eq!(
        prod2_record.other_branch_latest_time,
        BlockSlot::new(102),
        "the record prod-2 derived itself, not the leader's proposal"
    );

    // 5. Kill dvt-prod-2 too (only 1 < 2 share left): dvt-prod-1 MUST fail closed on X4!
    handles[1].shutdown();
    tokio::time::sleep(Duration::from_millis(120)).await;
    assert!(
        threshold_sign(&signer1, &x4, true, 104).await.is_err(),
        "single remaining share (1 < 2) MUST fail closed and never emit a vote"
    );

    handles[0].shutdown();
}

/// Genesis Savanna header state (slot 100, one producer) of the validating-cosigner tests.
fn test_genesis() -> Arc<SavannaBlockHeaderState> {
    let producer: Name = "proda".parse().unwrap();
    let block_key = PrivateKey::from_k1_bytes([0x11u8; 32]).unwrap();
    let fin_sk = BlsSecretKey::from_seed(&[23u8; 32]).unwrap();
    let fin_pol = FinalizerPolicy {
        generation: 1,
        threshold: 1,
        finalizers: vec![FinalizerAuthority {
            description: "fin-0".to_owned(),
            weight: 1,
            public_key: fin_sk.public_key(),
        }],
    };
    let schedule = ProducerAuthoritySchedule {
        version: 1,
        producers: vec![ProducerAuthority {
            producer_name: producer,
            authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                threshold: 1,
                keys: vec![KeyWeight {
                    key: block_key.public_key(),
                    weight: 1,
                }],
            }),
        }],
    };
    let mut prev_id = [0u8; 32];
    prev_id[0..4].copy_from_slice(&99u32.to_be_bytes());
    let fin_ext = FinalityExtension {
        qc_claim: antelope_primitives::QcClaim {
            block_num: 100,
            is_strong_qc: false,
        },
        new_finalizer_policy_diff: Some(FinalizerPolicy::default().create_diff(&fin_pol).unwrap()),
        new_proposer_policy_diff: None,
    };
    let header = BlockHeader {
        timestamp: BlockSlot::new(100),
        producer,
        confirmed: 0,
        previous: Checksum256::from_bytes(prev_id),
        transaction_mroot: Checksum256::ZERO,
        action_mroot: Checksum256::ZERO,
        schedule_version: 1,
        new_producers: None,
        header_extensions: vec![HeaderExtension::Finality(fin_ext).to_extension().unwrap()],
    };
    Arc::new(
        SavannaBlockHeaderState::from_savanna_genesis(header, BTreeSet::new(), schedule).unwrap(),
    )
}

/// Child of `parent` at `slot`; `salt` changes the transaction root so siblings at the same
/// slot are distinct, conflicting blocks.
fn test_child(
    parent: &SavannaBlockHeaderState,
    slot: u32,
    salt: u8,
) -> Arc<SavannaBlockHeaderState> {
    let timing = TimingSpec::ANTELOPE_500MS;
    let slot = BlockSlot::new(slot);
    let applied = parent
        .build_next_header_state(
            NextHeaderBuildInput {
                timestamp: slot,
                producer: parent
                    .producer_for_block_at(slot, &timing)
                    .unwrap()
                    .producer_name,
                transaction_mroot: Checksum256::from_bytes([salt; 32]),
                qc_claim: parent.latest_qc_claim(),
                finality_mroot_claim: Checksum256::ZERO,
                new_protocol_feature_activations: Vec::new(),
                new_proposer_policy: None,
                new_finalizer_policy: None,
            },
            &timing,
        )
        .unwrap();
    Arc::new(applied.state)
}

/// Asks the leader's threshold signer for a vote on `hs`, proposing `hs` as last vote and lock
/// at `claimed_slot` (a compromised leader may lie about it).
async fn threshold_sign(
    signer: &Arc<dyn FinalizerVoteSigner>,
    hs: &SavannaBlockHeaderState,
    strong: bool,
    claimed_slot: u32,
) -> Result<BlsSignature, FinalityError> {
    let mut br = hs.make_block_ref();
    br.timestamp = BlockSlot::new(claimed_slot);
    let fsi = FinalizerSafetyInfo {
        last_vote: Some(br.clone()),
        lock: Some(br),
        other_branch_latest_time: BlockSlot::ZERO,
    };
    let (block_id, digest) = (hs.block_id(), hs.strong_digest());
    let signer = Arc::clone(signer);
    tokio::task::spawn_blocking(move || signer.sign_vote(block_id, &digest, strong, &fsi))
        .await
        .unwrap()
}

/// A mesh of `n` producers (no witness), each holding one share of a `threshold`-of-`n` split
/// key, with the cosigners' wall clock at `wall`. `prod-0` (lowest priority value) leads.
struct ProducerMesh {
    _tmp: tempfile::TempDir,
    handles: Vec<HaMeshHandle>,
    master_sk: [u8; 32],
}

async fn start_producer_mesh(
    cluster: &str,
    n: usize,
    threshold: u16,
    wall: &ManualClock,
) -> ProducerMesh {
    let tmp = tempfile::tempdir().unwrap();
    let mut ports = Vec::new();
    for _ in 0..n {
        ports.push(free_port().await);
    }
    let ids: Vec<String> = (0..n).map(|i| format!("prod-{i}")).collect();
    let master_sk = bls_secret_key_from_seed(&[0x3C; 32]).unwrap();
    let shares = split_bls_secret_key(&master_sk, threshold, u16::try_from(n).unwrap()).unwrap();
    let mut pubs = Vec::new();
    let mut id_keys = Vec::new();
    let mut share_files = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sk = MeshIdentitySecret::generate().unwrap();
        let kp = tmp.path().join(format!("{id}.key"));
        fs::write(&kp, sk.to_prefixed_hex()).unwrap();
        pubs.push(sk.public_key().to_prefixed_hex());
        id_keys.push(kp);
        let sp = tmp.path().join(format!("{id}-share.json"));
        fs::write(&sp, shares[i].to_json_pretty().unwrap()).unwrap();
        share_files.push(sp);
    }
    let mut handles = Vec::new();
    for idx in 0..n {
        let cfg = HaMeshConfig {
            enabled: true,
            cluster_id: cluster.to_owned(),
            node_id: ids[idx].clone(),
            role: HaNodeRole::Producer,
            listen: format!("127.0.0.1:{}", ports[idx]),
            identity_key_file: id_keys[idx].clone(),
            state_file: tmp.path().join(format!("{}_ha.dat", ids[idx])),
            safety_mirror_file: None,
            // Widely spaced election timeouts (`election_timeout_ms + 2 * priority`) so the
            // candidates never split the vote.
            priority: if idx == 0 {
                10
            } else {
                150 * u32::try_from(idx).unwrap()
            },
            heartbeat_interval_ms: 50,
            lease_ttl_ms: 250,
            election_timeout_ms: 350,
            lease_safety_margin_ms: None,
            max_clock_drift_ppm: 1_000,
            fsi_sync_mode: FsiSyncMode::Quorum,
            fsi_sync_timeout_ms: 200,
            max_head_lag_ms: 5_000,
            allow_non_durable_state: true,
            threshold_bls_share_file: Some(share_files[idx].clone()),
            threshold_sign_timeout_ms: 800,
            threshold_cosign_wait_ms: Some(150),
            chain_timing: Some(ANTELOPE_500MS_TIMING),
            max_future_vote_ms: 5_000,
            peers: (0..n)
                .filter(|&j| j != idx)
                .map(|j| HaMeshPeerConfig {
                    id: ids[j].clone(),
                    address: format!("127.0.0.1:{}", ports[j]),
                    public_key: pubs[j].clone(),
                    role: HaNodeRole::Producer,
                })
                .collect(),
        };
        let sf = FileSafetyStore::open_without_dir_sync_for_dev(
            tmp.path().join(format!("{}_safety.dat", ids[idx])),
        )
        .unwrap();
        let (h, _rx) = HaMeshService::start_with_clocks(
            cfg,
            sf,
            Arc::new(MonotonicClock),
            Arc::new(wall.clone()),
        )
        .await
        .unwrap();
        handles.push(h);
    }
    let mut ready = false;
    for _ in 0..200 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st = handles[0].status().await.unwrap();
        if !(st.state == HaRoleState::Active
            && st.signing_allowed
            && st.connected_voting_nodes == n)
        {
            continue;
        }
        // Every cosigner must also follow prod-0, or it refuses a cosign request as non_leader
        // until its first heartbeat from the new leader lands.
        let mut followers_ready = true;
        for h in &handles[1..] {
            let st = h.status().await.unwrap();
            if st.leader_id.as_deref() != Some(ids[0].as_str()) {
                followers_ready = false;
                break;
            }
        }
        if followers_ready {
            ready = true;
            break;
        }
    }
    if !ready {
        let mut statuses = Vec::new();
        for h in &handles {
            statuses.push(h.status().await.map_err(|e| e.to_string()));
        }
        panic!("prod-0 should lead a fully connected {n}-producer mesh: {statuses:#?}");
    }
    ProducerMesh {
        _tmp: tmp,
        handles,
        master_sk,
    }
}

/// PRR-068 Stage B, disjoint routing: a compromised leader sends conflicting blocks A and B
/// (same slot) to disjoint cosigners. With 3 validating producers at `t = 2` both combine,
/// which is the documented limit of that layout (reported as not compromise tolerant); with 4
/// validating producers at `t = 3` the second signature is impossible.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leader_routes_conflicting_requests_to_disjoint_cosigners() {
    let g = test_genesis();
    let a = test_child(&g, 101, 0x0A);
    let b = test_child(&g, 101, 0x0B);
    let wall = ManualClock::new(ANTELOPE_500MS_TIMING.slot_unix_ms(BlockSlot::new(103)));

    // 3 validating producers, t = 2: {L, S1} signs A and {L, S2} signs B.
    let mesh = start_producer_mesh("disjoint-3p", 3, 2, &wall).await;
    let st = mesh.handles[0].status().await.unwrap();
    assert!(st.threshold_validating_cosigner);
    assert!(
        !st.threshold_compromise_tolerant,
        "3 producers at t = 2 cannot stop disjoint routing"
    );
    let index = |i: usize| mesh.handles[i].validated_block_index().unwrap();
    for hs in [&g, &a] {
        index(1).insert(Arc::clone(hs));
    }
    for hs in [&g, &b] {
        index(2).insert(Arc::clone(hs));
    }
    let leader = mesh.handles[0].threshold_signer().unwrap();
    let sig_a = threshold_sign(&leader, &a, true, 101)
        .await
        .expect("A via S1");
    let sig_b = threshold_sign(&leader, &b, true, 101)
        .await
        .expect("B via S2");
    assert_eq!(
        sig_a,
        bls_sign(&mesh.master_sk, a.strong_digest().as_bytes()).unwrap()
    );
    assert_eq!(
        sig_b,
        bls_sign(&mesh.master_sk, b.strong_digest().as_bytes()).unwrap()
    );
    for h in &mesh.handles {
        h.shutdown();
    }

    // 4 validating producers, t = 3: A reaches {S1, S2}, B reaches {S2, S3}. S2 voted A at
    // slot 101 itself, so B gets at most {L, S3}.
    let mesh = start_producer_mesh("disjoint-4p", 4, 3, &wall).await;
    let st = mesh.handles[0].status().await.unwrap();
    assert!(
        st.threshold_compromise_tolerant,
        "4 validating producers at t = 3 are compromise tolerant"
    );
    assert_eq!(st.threshold_crash_tolerance, Some(1));
    let index = |i: usize| mesh.handles[i].validated_block_index().unwrap();
    for i in [1, 2] {
        index(i).insert(Arc::clone(&g));
        index(i).insert(Arc::clone(&a));
    }
    for i in [2, 3] {
        index(i).insert(Arc::clone(&g));
        index(i).insert(Arc::clone(&b));
    }
    let leader = mesh.handles[0].threshold_signer().unwrap();
    let sig_a = threshold_sign(&leader, &a, true, 101)
        .await
        .expect("A via S1, S2");
    bls_verify(
        &bls_public_key_from_secret(&mesh.master_sk).unwrap(),
        a.strong_digest().as_bytes(),
        &sig_a,
    )
    .unwrap();
    // Let S2 finish persisting its vote on A.
    tokio::time::sleep(Duration::from_millis(80)).await;
    // The leader also lies about B's slot (102), which a non-validating S2 would accept as a
    // newer vote: S2 checks B's real slot and refuses either way.
    assert!(
        threshold_sign(&leader, &b, true, 102).await.is_err(),
        "the conflicting B must not reach 3 shares with a fake slot"
    );
    assert!(
        threshold_sign(&leader, &b, true, 101).await.is_err(),
        "the conflicting B must not reach 3 shares at its real slot"
    );
    let rejected = mesh.handles[2].metrics_snapshot().cosign_rejected;
    let count = |reason: CosignRejectReason| {
        rejected[CosignRejectReason::ALL
            .iter()
            .position(|r| *r == reason)
            .unwrap()]
    };
    assert!(
        count(CosignRejectReason::Binding) >= 1,
        "S2 refused B's fake slot"
    );
    assert!(
        count(CosignRejectReason::Monotonicity) >= 1,
        "S2 refused B at its voted slot"
    );
    for h in &mesh.handles {
        h.shutdown();
    }
}

/// Test block network: the leader reads raw blocks from it (sent as request trailers) and a
/// cosigner "applies" a trailer block by indexing its header state after `delay`.
#[derive(Clone)]
struct TestBlockNet {
    blocks: Arc<std::sync::Mutex<HashMap<Checksum256, Arc<SavannaBlockHeaderState>>>>,
    index: Option<HaValidatedBlockIndex>,
    delay: Duration,
    ingested: Arc<std::sync::atomic::AtomicUsize>,
}

impl HaBlockIngest for TestBlockNet {
    /// The block's `fc::raw` header: a cosigner checks that it hashes to the requested id
    /// before ingesting it (the rest of a signed block is not needed by this test net).
    fn raw_block(&self, block_id: &Checksum256) -> Option<Vec<u8>> {
        let hs = self.blocks.lock().unwrap().get(block_id).cloned()?;
        Some(hs.header().to_fc_bytes().unwrap())
    }

    fn ingest_raw_block(&self, raw_signed_block: Vec<u8>) -> HaIngestFuture {
        self.ingested
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id =
            antelope_node::block_log_spring::compute_block_id_from_raw(&raw_signed_block).unwrap();
        let hs = self.blocks.lock().unwrap().get(&id).cloned();
        let (index, delay) = (self.index.clone(), self.delay);
        Box::pin(async move {
            tokio::time::sleep(delay).await;
            match (index, hs) {
                (Some(index), Some(hs)) => {
                    index.insert(hs);
                    Ok(())
                }
                _ => Err("unknown block".to_owned()),
            }
        })
    }
}

/// PRR-068 Stage B, same-cosigner variant: a compromised leader that already got votes at a
/// slot cannot obtain one for a conflicting block there by declaring a later slot (signed
/// before Stage B, which persisted the leader's claimed slot). The blocks reach the standbys
/// only through the request's raw block trailer.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn dvt_compromised_leader_cannot_equivocate_by_lying_about_slot() {
    let g = test_genesis();
    let x1 = test_child(&g, 101, 0);
    let x2 = test_child(&x1, 102, 0);
    let c = test_child(&x1, 102, 0xCC);
    let wall = ManualClock::new(ANTELOPE_500MS_TIMING.slot_unix_ms(BlockSlot::new(104)));
    let mesh = start_producer_mesh("lying-slot-3p", 3, 2, &wall).await;
    let blocks = Arc::new(std::sync::Mutex::new(HashMap::new()));
    for hs in [&g, &x1, &x2, &c] {
        blocks.lock().unwrap().insert(hs.block_id(), Arc::clone(hs));
    }
    let mut nets = Vec::new();
    for h in &mesh.handles {
        let net = TestBlockNet {
            blocks: Arc::clone(&blocks),
            index: h.validated_block_index(),
            delay: Duration::from_millis(60),
            ingested: Arc::default(),
        };
        assert!(h.set_block_ingest(Arc::new(net.clone())));
        nets.push(net);
        // Each standby knows only genesis; X1, X2 and C arrive in request trailers.
        h.validated_block_index().unwrap().insert(Arc::clone(&g));
    }
    let leader = mesh.handles[0].threshold_signer().unwrap();
    threshold_sign(&leader, &x1, true, 101)
        .await
        .expect("X1, applied from the trailer");
    threshold_sign(&leader, &x2, true, 102)
        .await
        .expect("X2, applied from the trailer");
    assert!(
        nets[1].ingested.load(std::sync::atomic::Ordering::Relaxed) >= 1,
        "the standby applied a trailer block"
    );
    // Let both standbys finish persisting X2.
    tokio::time::sleep(Duration::from_millis(120)).await;

    // C really sits at slot 102: lying about its slot is refused, and so is the truth.
    assert!(
        threshold_sign(&leader, &c, true, 103).await.is_err(),
        "a conflicting block with a fake later slot must not be cosigned"
    );
    assert!(
        threshold_sign(&leader, &c, false, 102).await.is_err(),
        "a conflicting block at an already voted slot must not be cosigned"
    );
    for h in &mesh.handles[1..] {
        let record = h
            .safety_store()
            .load(&bls_public_key_from_secret(&mesh.master_sk).unwrap());
        assert_eq!(
            record.unwrap().and_then(|r| r.last_vote),
            Some(x2.make_block_ref()),
            "each standby's last vote stays on X2"
        );
    }
    for h in &mesh.handles {
        h.shutdown();
    }
}

/// Leader side of one vote through the real finalizer path (`FinalizerVoterPool::maybe_vote`):
/// decide on the leader's own group-key record, persist it through the `[ha_mesh]` safety store
/// (`persist_before_vote`), then sign with the threshold signer. Runs on a blocking thread like
/// the finalizer worker.
async fn leader_real_vote(
    store: &HaSafetyStore,
    signer: &Arc<dyn FinalizerVoteSigner>,
    group_pk: BlsPublicKey,
    hs: &Arc<SavannaBlockHeaderState>,
) -> Result<BlsSignature, FinalityError> {
    let (mut store, signer, hs) = (store.clone(), Arc::clone(signer), Arc::clone(hs));
    tokio::task::spawn_blocking(move || {
        let local = store
            .load(&group_pk)?
            .unwrap_or_else(|| FinalizerSafetyInfo {
                last_vote: None,
                lock: Some(
                    hs.core()
                        .get_block_reference(hs.last_final_block_num())
                        .unwrap()
                        .clone(),
                ),
                other_branch_latest_time: BlockSlot::ZERO,
            });
        let eval = decide_vote_for_core(&local, &hs.make_block_ref(), hs.core());
        if !eval.monotony_check || eval.decision == VoteDecision::NoVote {
            return Err(FinalityError::Safety(
                antelope_finality::SafetyStoreError::Io(format!(
                    "leader would not vote: {:?}",
                    eval.decision
                )),
            ));
        }
        store.persist_before_vote(&group_pk, &eval.updated_fsi)?;
        signer.sign_vote(
            hs.block_id(),
            &hs.strong_digest(),
            eval.decision == VoteDecision::Strong,
            &eval.updated_fsi,
        )
    })
    .await
    .unwrap()
}

/// PRR-068 Stage B regression: the leader votes through the real path (its `[ha_mesh]` safety
/// store persists the group-key record before the threshold signer asks for shares) with
/// `fsi_sync_mode = quorum`. That record must not reach the validating standbys ahead of the
/// cosign request (they would refuse every honest vote as `monotonicity`): each standby decides
/// on its own record and the vote reaches the threshold, while a conflicting block at the
/// voted slot is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leader_real_vote_path_reaches_threshold_on_validating_standbys() {
    let g = test_genesis();
    let x1 = test_child(&g, 101, 0);
    let x2 = test_child(&x1, 102, 0);
    let c = test_child(&x1, 102, 0xCC);
    let wall = ManualClock::new(ANTELOPE_500MS_TIMING.slot_unix_ms(BlockSlot::new(104)));
    let mesh = start_producer_mesh("real-path-3p", 3, 2, &wall).await;
    let group_pk = bls_public_key_from_secret(&mesh.master_sk).unwrap();
    for h in &mesh.handles[1..] {
        for hs in [&g, &x1, &x2, &c] {
            h.validated_block_index().unwrap().insert(Arc::clone(hs));
        }
    }
    let leader_store = mesh.handles[0].safety_store();
    let leader = mesh.handles[0].threshold_signer().unwrap();
    let monotonicity_refusals = |h: &HaMeshHandle| {
        h.metrics_snapshot().cosign_rejected[CosignRejectReason::ALL
            .iter()
            .position(|r| *r == CosignRejectReason::Monotonicity)
            .unwrap()]
    };

    for hs in [&x1, &x2] {
        let sig = leader_real_vote(&leader_store, &leader, group_pk, hs)
            .await
            .unwrap_or_else(|e| panic!("honest vote on #{} must combine: {e}", hs.block_num()));
        bls_verify(&group_pk, hs.strong_digest().as_bytes(), &sig).unwrap();
    }
    for h in &mesh.handles[1..] {
        assert_eq!(
            monotonicity_refusals(h),
            0,
            "no honest vote is refused as monotonicity"
        );
    }
    // Wait until both standbys persisted their own vote on X2.
    for h in &mesh.handles[1..] {
        let mut persisted = false;
        for _ in 0..200 {
            let last = h
                .safety_store()
                .load(&group_pk)
                .unwrap()
                .and_then(|r| r.last_vote);
            if last == Some(x2.make_block_ref()) {
                persisted = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(persisted, "each standby's own record holds X2");
    }

    // C conflicts with X2 at slot 102: the leader's own record refuses it, and a compromised
    // leader skipping that record cannot get the standbys' shares either.
    assert!(
        leader_real_vote(&leader_store, &leader, group_pk, &c)
            .await
            .is_err(),
        "the leader's own record refuses the conflicting block"
    );
    assert!(
        threshold_sign(&leader, &c, false, 102).await.is_err(),
        "the standbys refuse the conflicting block at the voted slot"
    );
    for h in &mesh.handles[1..] {
        assert!(monotonicity_refusals(h) >= 1, "refused as monotonicity");
    }
    for h in &mesh.handles {
        h.shutdown();
    }
}

/// PRR-068: a node loading a threshold share must know the chain's block timing, otherwise
/// its cosigner cannot bound proposed vote timestamps by wall-clock time.
#[tokio::test]
async fn threshold_share_without_chain_timing_refuses_to_start() {
    let tmp = tempfile::tempdir().unwrap();
    let master_sk = bls_secret_key_from_seed(&[0x19; 32]).unwrap();
    let shares = split_bls_secret_key(&master_sk, 2, 3).unwrap();
    let share_path = tmp.path().join("share-1.json");
    fs::write(&share_path, shares[0].to_json_pretty().unwrap()).unwrap();
    let sk = MeshIdentitySecret::generate().unwrap();
    let key_path = tmp.path().join("prod.key");
    fs::write(&key_path, sk.to_prefixed_hex()).unwrap();
    let peer_pk = MeshIdentitySecret::generate()
        .unwrap()
        .public_key()
        .to_prefixed_hex();
    let cfg = HaMeshConfig {
        enabled: true,
        cluster_id: "no-timing".to_owned(),
        node_id: "prod-1".to_owned(),
        role: HaNodeRole::Producer,
        listen: "127.0.0.1:0".to_owned(),
        identity_key_file: key_path,
        state_file: tmp.path().join("ha.dat"),
        safety_mirror_file: None,
        priority: 10,
        heartbeat_interval_ms: 50,
        lease_ttl_ms: 250,
        election_timeout_ms: 350,
        lease_safety_margin_ms: None,
        max_clock_drift_ppm: 1_000,
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 150,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
        threshold_bls_share_file: Some(share_path),
        threshold_sign_timeout_ms: 120,
        threshold_cosign_wait_ms: None,
        chain_timing: None,
        max_future_vote_ms: 5_000,
        peers: vec![HaMeshPeerConfig {
            id: "prod-2".to_owned(),
            address: "127.0.0.1:0".to_owned(),
            public_key: peer_pk,
            role: HaNodeRole::Producer,
        }],
    };
    let open =
        || FileSafetyStore::open_without_dir_sync_for_dev(tmp.path().join("safety.dat")).unwrap();
    let err = HaMeshService::start(cfg.clone(), open())
        .await
        .map(|_| ())
        .unwrap_err()
        .to_string();
    assert!(err.contains("chain_timing"), "{err}");

    let mut with_timing = cfg;
    with_timing.chain_timing = Some(ANTELOPE_500MS_TIMING);
    let (handle, _rx) = HaMeshService::start(with_timing, open()).await.unwrap();
    let snap = handle.metrics_snapshot();
    let tol = snap.threshold_tolerance.expect("threshold share loaded");
    assert!(!tol.compromise_tolerant);
    assert_eq!(tol.crash_tolerance, 1);
    handle.shutdown();
}

#[tokio::test]
async fn nat_firewall_fallback_dial_achieves_full_mesh_failover_and_dvt_signing() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port().await, free_port().await, free_port().await];
    // Allocate a separate unused loopback port that is never bound, simulating an inbound
    // firewall drop (e.g. Windows Firewall) blocking connections to `prod-standby`.
    let unreachable_standby_port = loop {
        let candidate = free_port().await;
        if !ports.contains(&candidate) {
            break candidate;
        }
    };

    // Lexicographic ordering guarantees `a-witness < prod-primary < prod-standby`:
    // both `a-witness` and `prod-primary` are primary dialers toward `prod-standby`, while
    // `prod-standby` is the larger-node_id fallback dialer toward both peers.
    let ids = ["a-witness", "prod-primary", "prod-standby"];
    assert!(ids[0] < ids[2], "witness node_id must sort before standby");
    assert!(ids[1] < ids[2], "primary node_id must sort before standby");
    let roles = [
        HaNodeRole::Witness,
        HaNodeRole::Producer,
        HaNodeRole::Producer,
    ];
    let prios = [100u32, 10, 20];

    let master_sk = bls_secret_key_from_seed(&[0x5A; 32]).unwrap();
    let group_pk = bls_public_key_from_secret(&master_sk).unwrap();
    let shares = split_bls_secret_key(&master_sk, 2, 3).unwrap();

    let mut pubs = Vec::new();
    let mut id_keys = Vec::new();
    let mut share_files = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sk = MeshIdentitySecret::generate().unwrap();
        let kp = tmp.path().join(format!("{id}.key"));
        fs::write(&kp, sk.to_prefixed_hex()).unwrap();
        pubs.push(sk.public_key().to_prefixed_hex());
        id_keys.push(kp);

        let sp = tmp.path().join(format!("nat-share-{}.json", i + 1));
        fs::write(&sp, shares[i].to_json_pretty().unwrap()).unwrap();
        share_files.push(sp);
    }

    let make_cfg = |idx: usize| HaMeshConfig {
        enabled: true,
        cluster_id: "nat-fallback-dvt".to_owned(),
        node_id: ids[idx].to_owned(),
        role: roles[idx],
        listen: format!("127.0.0.1:{}", ports[idx]),
        identity_key_file: id_keys[idx].clone(),
        state_file: tmp.path().join(format!("{}_ha.dat", ids[idx])),
        safety_mirror_file: Some(tmp.path().join(format!("{}_safety.dat", ids[idx]))),
        priority: prios[idx],
        heartbeat_interval_ms: 60,
        lease_ttl_ms: 420,
        election_timeout_ms: 540,
        lease_safety_margin_ms: None,
        max_clock_drift_ppm: 1_000,
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 250,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
        threshold_bls_share_file: Some(share_files[idx].clone()),
        threshold_sign_timeout_ms: 600,
        threshold_cosign_wait_ms: None,
        chain_timing: Some(ANTELOPE_500MS_TIMING),
        max_future_vote_ms: 5_000,
        peers: (0..3)
            .filter(|&j| j != idx)
            .map(|j| {
                // Both smaller-ID peers (`a-witness` and `prod-primary`) get an unreachable
                // address for `prod-standby`, simulating inbound firewall drop on the standby.
                // `prod-standby` has the real listen addresses of both peers and must connect
                // via its larger-node_id fallback dialer.
                let peer_port = if j == 2 {
                    unreachable_standby_port
                } else {
                    ports[j]
                };
                HaMeshPeerConfig {
                    id: ids[j].to_owned(),
                    address: format!("127.0.0.1:{peer_port}"),
                    public_key: pubs[j].clone(),
                    role: roles[j],
                }
            })
            .collect(),
    };

    let mut handles = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sf = FileSafetyStore::open_without_dir_sync_for_dev(
            tmp.path().join(format!("{id}_safety.dat")),
        )
        .unwrap();
        let (h, _rx) = HaMeshService::start(make_cfg(i), sf).await.unwrap();
        handles.push(h);
    }

    // 1. Wait for fallback dialing to achieve full 3-of-3 pairwise mesh connectivity on all nodes
    //    and for `prod-primary` (priority 10) to hold the Active lease.
    let mut full_mesh_and_primary_active = false;
    for _ in 0..160 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let sw = handles[0].status().await.unwrap();
        let sp = handles[1].status().await.unwrap();
        let ss = handles[2].status().await.unwrap();
        let all_connected = sw.connected_voting_nodes == 3
            && sp.connected_voting_nodes == 3
            && ss.connected_voting_nodes == 3
            && sw.peers.iter().all(|p| p.connected)
            && sp.peers.iter().all(|p| p.connected)
            && ss.peers.iter().all(|p| p.connected);
        if all_connected
            && sp.state == HaRoleState::Active
            && sp.signing_allowed
            && ss.state == HaRoleState::Standby
            && !ss.signing_allowed
        {
            full_mesh_and_primary_active = true;
            break;
        }
    }
    assert!(
        full_mesh_and_primary_active,
        "larger-node_id standby must connect via fallback dialing to achieve full 3-of-3 pairwise mesh connectivity"
    );

    let mk_block = |slot: u32, salt: u8| {
        let mut bid = [salt; 32];
        bid[0..4].copy_from_slice(&slot.to_be_bytes());
        let mut fdig = [salt.wrapping_add(1); 32];
        fdig[0..4].copy_from_slice(&slot.to_be_bytes());
        let block_id = Checksum256::from_bytes(bid);
        let finality_digest = Checksum256::from_bytes(fdig);
        let br = BlockRef::new(block_id, BlockSlot::new(slot), finality_digest, 1, 0);
        let fsi = FinalizerSafetyInfo {
            last_vote: Some(br.clone()),
            lock: Some(br),
            other_branch_latest_time: BlockSlot::ZERO,
        };
        (block_id, finality_digest, fsi)
    };

    // 2. Primary signs a 2-of-3 DVT strong vote at slot 3000 before crashing.
    let primary_signer = handles[1].threshold_signer().unwrap();
    let (bid_3000, fdig_3000, fsi_3000) = mk_block(3000, 0x31);
    let sig_3000 = tokio::task::spawn_blocking(move || {
        primary_signer.sign_vote(bid_3000, &fdig_3000, true, &fsi_3000)
    })
    .await
    .unwrap()
    .expect("primary 2-of-3 DVT vote at slot 3000 must succeed");
    assert_eq!(
        sig_3000,
        bls_sign(&master_sk, fdig_3000.as_bytes()).unwrap()
    );
    bls_verify(&group_pk, fdig_3000.as_bytes(), &sig_3000).unwrap();

    // Give both remote cosigners a brief moment to persist slot 3000 before primary crashes.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. Crash `prod-primary`: `prod-standby` must automatically fail over using the
    //    fallback-dialed encrypted link to `a-witness`!
    handles[1].shutdown();

    let mut standby_promoted = false;
    for _ in 0..100 {
        tokio::time::sleep(Duration::from_millis(50)).await;
        let sw = handles[0].status().await.unwrap();
        let ss = handles[2].status().await.unwrap();
        let witness_linked = ss.peers.iter().any(|p| p.id == "a-witness" && p.connected);
        if ss.state == HaRoleState::Active
            && ss.signing_allowed
            && ss.connected_voting_nodes == 2
            && witness_linked
            && sw.leader_id.as_deref() == Some("prod-standby")
        {
            standby_promoted = true;
            break;
        }
    }
    assert!(
        standby_promoted,
        "prod-standby must automatically fail over to Active with a-witness over fallback link"
    );

    // 4. Promoted `prod-standby` completes 2-of-3 DVT signing at slot 3001 with `a-witness`
    //    as its sole remaining cosigner over the fallback-dialed AHAM01 connection.
    let standby_signer = handles[2].threshold_signer().unwrap();
    let (bid_3001, fdig_3001, fsi_3001) = mk_block(3001, 0x42);
    let s2 = standby_signer.clone();
    let sig_3001 =
        tokio::task::spawn_blocking(move || s2.sign_vote(bid_3001, &fdig_3001, true, &fsi_3001))
            .await
            .unwrap()
            .expect(
                "promoted standby 2-of-3 DVT strong vote at slot 3001 must succeed with witness",
            );
    assert_eq!(
        sig_3001,
        bls_sign(&master_sk, fdig_3001.as_bytes()).unwrap()
    );
    bls_verify(&group_pk, fdig_3001.as_bytes(), &sig_3001).unwrap();

    // 5. SB-04 equivocation guard remains intact across fallback failover: competing vote at
    //    already-signed slot 3000 must be rejected.
    let (bid_equiv, fdig_equiv, fsi_equiv) = mk_block(3000, 0xEE);
    let equiv_res = tokio::task::spawn_blocking(move || {
        standby_signer.sign_vote(bid_equiv, &fdig_equiv, true, &fsi_equiv)
    })
    .await
    .unwrap();
    assert!(
        equiv_res.is_err(),
        "promoted standby + witness must reject equivocation at slot 3000 after failover"
    );

    handles[0].shutdown();
    handles[2].shutdown();
}
