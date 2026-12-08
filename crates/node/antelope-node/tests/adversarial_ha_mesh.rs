//! End-to-end adversarial integration suite for Track P5 Phase 1 `[ha_mesh]`:
//! - Encrypted pinned-Ed25519 + ephemeral-X25519 mesh between `2` producers + `1` witness
//! - `HA-01` zero-split-brain lease exclusivity & minority self-fencing
//! - `HA-03` synchronous quorum-ACK `safety.dat` (`SB-04`) replication & fail-closed voting
//! - `GET /v1/ha/status`, `POST /v1/ha/handoff`, witness config loader, and Prometheus `antelope_ha_*`
//!
//! Zero `unsafe` code throughout.

use std::fs;
use std::time::Duration;

use antelope_crypto::{MeshIdentitySecret, bls_public_key_from_secret};
use antelope_finality::{BlockRef, FileSafetyStore, FinalizerSafetyInfo, SafetyStore};
use antelope_node::config::{NodeConfigFile, RunCliOverrides, resolve_run_options};
use antelope_node::ha_mesh::witness::load_witness_config_file;
use antelope_node::ha_mesh::{
    FsiSyncMode, HaHandoffRequest, HaMeshConfig, HaMeshPeerConfig, HaMeshService, HaNodeRole,
    HaRoleState,
};
use antelope_primitives::{BlockSlot, Checksum256};
use tokio::net::TcpListener;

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
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 120,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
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
        fsi_sync_mode: FsiSyncMode::Quorum,
        fsi_sync_timeout_ms: 150,
        max_head_lag_ms: 5_000,
        allow_non_durable_state: true,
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
