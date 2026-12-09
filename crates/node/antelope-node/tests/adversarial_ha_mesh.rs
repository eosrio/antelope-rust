//! End-to-end adversarial integration suite for Track P5 Phase 1 `[ha_mesh]`:
//! - Encrypted pinned-Ed25519 + ephemeral-X25519 mesh between `2` producers + `1` witness
//! - `HA-01` zero-split-brain lease exclusivity & minority self-fencing
//! - `HA-03` synchronous quorum-ACK `safety.dat` (`SB-04`) replication & fail-closed voting
//! - `GET /v1/ha/status`, `POST /v1/ha/handoff`, witness config loader, and Prometheus `antelope_ha_*`
//!
//! Zero `unsafe` code throughout.

use std::fs;
use std::time::Duration;

use antelope_crypto::{
    MeshIdentitySecret, bls_public_key_from_secret, bls_secret_key_from_seed, bls_sign, bls_verify,
    savanna_weak_digest, split_bls_secret_key,
};
use antelope_finality::{BlockRef, FileSafetyStore, FinalizerSafetyInfo, SafetyStore};
use antelope_node::config::{NodeConfigFile, RunCliOverrides, resolve_run_options};
use antelope_node::ha_mesh::witness::load_witness_config_file;
use antelope_node::ha_mesh::{
    FsiSyncMode, HaChainTiming, HaHandoffRequest, HaMeshConfig, HaMeshPeerConfig, HaMeshService,
    HaNodeRole, HaRoleState,
};
use antelope_primitives::{BlockSlot, Checksum256};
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

#[tokio::test]
async fn quorum_fsi_replication_fails_closed_when_quorum_lost_and_recovers_on_failover() {
    let tmp = tempfile::tempdir().unwrap();
    let ports = [free_port().await, free_port().await, free_port().await];
    let ids = ["prod-a", "prod-b", "witness-c"];
    let roles = [
        HaNodeRole::Producer,
        HaNodeRole::Producer,
        HaNodeRole::Witness,
    ];
    let prios = [10u32, 20, 100];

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
        lease_ttl_ms: 250,
        election_timeout_ms: 350,
        lease_safety_margin_ms: None,
        max_clock_drift_ppm: 1_000,
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 150,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
        threshold_bls_share_file: None,
        threshold_sign_timeout_ms: 120,
        chain_timing: None,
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

    let mut handles = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sf = FileSafetyStore::open_without_dir_sync_for_dev(
            tmp.path().join(format!("{id}_safety.dat")),
        )
        .unwrap();
        let (h, _rx) = HaMeshService::start(make_cfg(i), sf).await.unwrap();
        handles.push(h);
    }

    // 1. Wait for prod-a to become Active.
    let mut a_active = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let sa = handles[0].status().await.unwrap();
        if sa.state == HaRoleState::Active && sa.signing_allowed {
            a_active = true;
            break;
        }
    }
    assert!(a_active, "prod-a should win initial Active lease");

    // 2. Persist a vote watermark at slot 1000 under quorum -> succeeds and replicates to prod-b & witness!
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
    tokio::task::spawn_blocking(move || store_a.persist_before_vote(&pk, &fsi_1000))
        .await
        .unwrap()
        .expect("quorum vote persist at slot 1000 must succeed");

    // 3. Coordinate handoff from prod-a -> prod-b and confirm prod-b inherits slot 1000 watermark!
    handles[0]
        .request_handoff(HaHandoffRequest {
            target: "prod-b".to_owned(),
            min_quiet_seconds: 0,
        })
        .await
        .unwrap();
    handles[0].complete_handoff_drain().await.unwrap();

    let mut b_active = false;
    for _ in 0..50 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let sb = handles[1].status().await.unwrap();
        if sb.state == HaRoleState::Active && sb.signing_allowed {
            b_active = true;
            break;
        }
    }
    assert!(b_active, "prod-b must acquire Active lease on handoff");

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

    // 4. Kill BOTH prod-a and witness-c so prod-b loses quorum -> prod-b MUST self-fence AND refuse slot 1001!
    handles[0].shutdown();
    handles[2].shutdown();
    tokio::time::sleep(Duration::from_millis(450)).await;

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
        threshold_sign_timeout_ms: 400,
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

    let mut handles = Vec::new();
    for (i, id) in ids.iter().enumerate() {
        let sf = FileSafetyStore::open_without_dir_sync_for_dev(
            tmp.path().join(format!("{id}_safety.dat")),
        )
        .unwrap();
        let (h, _rx) = HaMeshService::start(make_cfg(i), sf).await.unwrap();
        handles.push(h);
    }

    // 1. Wait for dvt-prod-1 to become Active; witness-3 NEVER has a threshold_signer (cosigner only!).
    assert!(handles[0].threshold_signer().is_some());
    assert!(handles[1].threshold_signer().is_some());
    assert!(handles[2].threshold_signer().is_none());

    let mut active = false;
    for _ in 0..60 {
        tokio::time::sleep(Duration::from_millis(40)).await;
        let st = handles[0].status().await.unwrap();
        if st.state == HaRoleState::Active && st.signing_allowed {
            assert!(st.threshold_bls_enabled);
            assert_eq!(st.threshold_share_index, Some(1));
            // PRR-068: 2P+1W at t = 2 is crash tolerant, not compromise tolerant.
            assert!(!st.threshold_compromise_tolerant);
            assert_eq!(st.threshold_crash_tolerance, Some(1));
            active = true;
            break;
        }
    }
    assert!(active, "dvt-prod-1 should win Active lease");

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

    // 2. Sign STRONG vote at slot 2000 over encrypted [ha_mesh] -> matches single-key Spring BLS bit-for-bit!
    let signer1 = handles[0].threshold_signer().unwrap();
    let (bid_2000, fdig_2000, fsi_2000) = mk_block(2000, 0x11);
    let s1 = signer1.clone();
    let sig_2000 =
        tokio::task::spawn_blocking(move || s1.sign_vote(bid_2000, &fdig_2000, true, &fsi_2000))
            .await
            .unwrap()
            .expect("2-of-3 strong vote at slot 2000 must succeed");
    let expected_2000 = bls_sign(&master_sk, fdig_2000.as_bytes()).unwrap();
    assert_eq!(
        sig_2000, expected_2000,
        "2-of-3 threshold strong signature MUST match single-key Spring BLS bit-for-bit"
    );
    bls_verify(&group_pk, fdig_2000.as_bytes(), &sig_2000).unwrap();

    // Wait briefly so BOTH remote cosigners (prod-2 and witness-3) finish persisting slot 2000.
    tokio::time::sleep(Duration::from_millis(80)).await;

    // 3. HA-04 BYZANTINE EQUIVOCATION ATTACK:
    //    Suppose dvt-prod-1 is compromised and attempts to double-sign a COMPETING fork at the
    //    EXACT SAME slot 2000! Both dvt-prod-2 AND dvt-witness-3 independently enforce SB-04 on
    //    their local safety.dat and MUST REFUSE to issue a 2nd share!
    let (bid_fork, fdig_fork, fsi_fork) = mk_block(2000, 0xEE);
    let s1_evil = signer1.clone();
    let equiv_res = tokio::task::spawn_blocking(move || {
        s1_evil.sign_vote(bid_fork, &fdig_fork, true, &fsi_fork)
    })
    .await
    .unwrap();
    assert!(
        equiv_res.is_err(),
        "HA-04 VIOLATION: remote cosigners MUST cryptographically block same-slot equivocation!"
    );

    // 4. Kill dvt-witness-3 (1 node down): remaining 2-of-3 {prod-1, prod-2} STILL sign WEAK vote at slot 2001!
    handles[2].shutdown();
    tokio::time::sleep(Duration::from_millis(80)).await;
    let (bid_2001, fdig_2001, fsi_2001) = mk_block(2001, 0x22);
    let s1_weak = signer1.clone();
    let sig_2001 = tokio::task::spawn_blocking(move || {
        s1_weak.sign_vote(bid_2001, &fdig_2001, false, &fsi_2001)
    })
    .await
    .unwrap()
    .expect("2-of-3 weak vote at slot 2001 must succeed with witness down");
    let weak_bytes = savanna_weak_digest(&fdig_2001);
    assert_eq!(sig_2001, bls_sign(&master_sk, &weak_bytes).unwrap());
    bls_verify(&group_pk, &weak_bytes, &sig_2001).unwrap();

    // 5. Kill dvt-prod-2 too (only 1 < 2 share left): dvt-prod-1 MUST fail closed on slot 2002!
    handles[1].shutdown();
    tokio::time::sleep(Duration::from_millis(120)).await;
    let (bid_2002, fdig_2002, fsi_2002) = mk_block(2002, 0x33);
    let fail_res = tokio::task::spawn_blocking(move || {
        signer1.sign_vote(bid_2002, &fdig_2002, true, &fsi_2002)
    })
    .await
    .unwrap();
    assert!(
        fail_res.is_err(),
        "single remaining share (1 < 2) MUST fail closed and never emit a vote"
    );

    handles[0].shutdown();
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
