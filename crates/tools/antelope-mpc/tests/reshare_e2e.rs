//! End-to-end dynamic committee resharing tests for `antelope-mpc`:
//! 1. In-process 3-domain cross-chain signing across `2-of-3 -> 3-of-5 -> 2-of-3` (preserving
//!    exact root public keys and derived EVM EIP-55, Solana Base58, Antelope K1, and BTC
//!    addresses; signing validly with brand-new operators; invalidating removed members).
//! 2. Real **5-process networked OS cluster** E2E over mutually authenticated `AMPC01` TCP +
//!    encrypted `ChaCha20-Poly1305` vaults + M1 bearer auth + CLI `reshare-arm` / `reshare-exec`:
//!    - Bootstraps `2-of-3` (Nodes `1, 2, 3`), spawns brand-new Nodes `4, 5` with no vaults.
//!    - Verifies unauthenticated (401), unconfirmed (400), unarmed (400), and replay (400) guards
//!      leave all vaults untouched.
//!    - Live-reshares `2-of-3 -> 3-of-5` (epoch `0 -> 1`) via CLI, kills old Nodes `1` & `2`, and
//!      signs Domain 0 (EVM EIP-1559 + EOSIO-canonical Antelope K1), Domain 1 (Solana FROST), and
//!      Domain 2 (BLS12-381 CKD) with `{3, 4, 5}` (two brand-new operators!).
//!    - Restarts Nodes `1` & `2` from their encrypted vaults using their original `2-of-3` TOML
//!      configs, confirming vault-persisted committee metadata restores the `3-of-5` committee.
//!    - Kills Node `5` (offline departed operator) and live-reshares `3-of-5 -> 2-of-3`
//!      (epoch `1 -> 2`), locking out still-running removed Node `4` and signing with `{1, 3}`.

mod common;

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use antelope_crypto::{CanonicalCheckMode, MeshIdentitySecret, is_canonical_k1, recover_k1};
use antelope_mpc::ckd_bls::{CkdEncryptedOutput, CkdEphemeralKeypair};
use antelope_mpc::cross_chain::{
    Eip1559Tx, SolanaTransferTx, ed25519_to_solana_address, eth_address_eip55, parse_eth_address,
    secp256k1_to_eth_address,
};
use antelope_mpc::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use antelope_mpc::kdf::{
    derive_app_id, derive_ed25519_child_pk, derive_secp256k1_child_pk, derive_tweak,
};
use antelope_mpc::net_node::{
    ADMIN_TOKEN_ENV, NetNodeConfig, NetNodeStatus, PeerEntry, ResharePlan, ReshareRootKeys,
};
use antelope_mpc::service::{
    EcdsaSignOptions, MpcCoordinator, MpcHttpServer, SignedResponse, ThresholdOutput,
};
use antelope_primitives::{Checksum256, Name};
use common::{
    CLUSTER_START_ATTEMPTS, ChildGuard, ReadyError, ReservedPorts, peer_entries_from,
    reserve_committee, reserve_committee_from, restart_node, spawn_node, spawn_reserved_nodes,
    wait_for_http,
};
use serde_json::Value;
use sha3::{Digest, Sha3_256};

const ADMIN_TOKEN: &str = "reshare-e2e-admin-token-0123456789abcdef";

fn http_call_with_auth(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    token: Option<&str>,
) -> (u16, String) {
    let started = Instant::now();
    let mut stream = TcpStream::connect(addr).expect("connect node http");
    stream
        .set_read_timeout(Some(Duration::from_secs(300)))
        .unwrap();
    let payload = body.unwrap_or("");
    let auth = token
        .map(|t| format!("Authorization: Bearer {t}\r\n"))
        .unwrap_or_default();
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n{auth}Connection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap_or_else(|err| {
        panic!(
            "HTTP {method} {path} to {addr} failed after {:?}: {err:?}",
            started.elapsed()
        )
    });
    let text = String::from_utf8(raw).unwrap();
    let (head, resp_body) = text.split_once("\r\n\r\n").unwrap();
    let code: u16 = head
        .lines()
        .next()
        .unwrap()
        .split_whitespace()
        .nth(1)
        .unwrap()
        .parse()
        .unwrap();
    (code, resp_body.to_owned())
}

fn http_call(addr: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let auth = if method == "POST" {
        Some(ADMIN_TOKEN)
    } else {
        None
    };
    http_call_with_auth(addr, method, path, body, auth)
}

fn wait_for_reachable_peers(addr: &str, expected: &[u16]) -> NetNodeStatus {
    let deadline = Instant::now() + Duration::from_secs(45);
    loop {
        let (c, body) = http_call(addr, "GET", "/v1/mpc/status", None);
        assert_eq!(c, 200, "GET /v1/mpc/status failed: {body}");
        let st: NetNodeStatus = serde_json::from_str(&body).unwrap();
        if st.reachable_peers == expected || Instant::now() >= deadline {
            return st;
        }
        thread::sleep(Duration::from_millis(100));
    }
}

fn write_reshare_node_config(
    dir: &Path,
    chain_id: Checksum256,
    id: u16,
    threshold: u16,
    (p2p_addr, http_addr): (&str, &str),
    secret: &MeshIdentitySecret,
    peers: Vec<PeerEntry>,
) -> (PathBuf, PathBuf) {
    let vault = dir.join(format!("node{id}.vault.json"));
    let cfg = NetNodeConfig {
        participant_id: id,
        threshold,
        cluster_id: "alcor-reshare-e2e".into(),
        chain_id: chain_id.to_string(),
        mpc_contract: "mpc.signer".into(),
        block_interval_ms: 200,
        require_sign_receipt: false,
        allow_direct_sign: true,
        p2p_listen: p2p_addr.to_owned(),
        http_listen: http_addr.to_owned(),
        identity_secret: secret.to_prefixed_hex(),
        vault_path: vault.to_string_lossy().into_owned(),
        vault_passphrase: format!("reshare-vault-pass-{id}!"),
        antelope_rpc_url: None,
        bootstrap_json_path: None,
        trust_anchor: None,
        observer_state_path: None,
        admin_token: ADMIN_TOKEN.into(),
        insecure_unauthenticated_admin: false,
        public_observe_and_sign: false,
        peer_io_timeout_secs: 60,
        ceremony_io_timeout_secs: 300,
        peers,
    };
    let cp = dir.join(format!("node{id}.toml"));
    fs::write(&cp, toml::to_string_pretty(&cfg).unwrap()).unwrap();
    (cp, vault)
}

struct StartedInitialCommittee {
    nodes: [ChildGuard; 3],
    joining_ports: [ReservedPorts; 2],
    cfg_paths: [PathBuf; 3],
    vault_paths: [PathBuf; 3],
    p2p_addrs: [String; 3],
    http_addrs: [String; 3],
    peers3: Vec<PeerEntry>,
}

/// Reserves all 5 committee nodes' `(p2p, http)` sockets simultaneously (10 distinct ports),
/// starts Nodes `1..=3` as the initial `2-of-3` committee with bounded `AddrInUse` retry, and
/// returns the still-bound `ReservedPorts` for joining Nodes `4..=5` so their ports stay locked
/// while epoch-0 DKG runs.
fn start_initial_committee(
    dir: &Path,
    chain_id: Checksum256,
    secrets: &[MeshIdentitySecret; 5],
) -> StartedInitialCommittee {
    let mut last_err = String::new();
    for attempt in 1..=CLUSTER_START_ATTEMPTS {
        let (ports5, all_peers) = reserve_committee(secrets);
        let [p1, p2, p3, p4, p5] = ports5;
        let initial_ports = [p1, p2, p3];
        let joining_ports = [p4, p5];
        let p2p_addrs = initial_ports.each_ref().map(ReservedPorts::p2p_addr);
        let http_addrs = initial_ports.each_ref().map(ReservedPorts::http_addr);
        let peers3 = all_peers[..3].to_vec();

        let mut cfg_paths = Vec::with_capacity(3);
        let mut vault_paths = Vec::with_capacity(3);
        for idx in 0..3 {
            let (cp, vp) = write_reshare_node_config(
                dir,
                chain_id,
                (idx + 1) as u16,
                2,
                (&p2p_addrs[idx], &http_addrs[idx]),
                &secrets[idx],
                peers3.clone(),
            );
            cfg_paths.push(cp);
            vault_paths.push(vp);
        }
        let cfg_paths: [PathBuf; 3] = cfg_paths.try_into().expect("three initial configs");
        let vault_paths: [PathBuf; 3] = vault_paths.try_into().expect("three initial vaults");

        match spawn_reserved_nodes(
            initial_ports,
            1,
            &cfg_paths,
            dir,
            &format!("attempt{attempt}"),
        ) {
            Ok(nodes) => {
                return StartedInitialCommittee {
                    nodes,
                    joining_ports,
                    cfg_paths,
                    vault_paths,
                    p2p_addrs,
                    http_addrs,
                    peers3,
                };
            }
            Err(ReadyError::AddrInUse(detail)) => {
                last_err = detail;
                drop(joining_ports);
            }
            Err(ReadyError::Fatal(detail)) => panic!("{detail}"),
        }
    }

    panic!(
        "initial 2-of-3 MPC committee failed to bind after {CLUSTER_START_ATTEMPTS} attempts: {last_err}"
    );
}

struct StartedJoiningNodes {
    nodes: [ChildGuard; 2],
    vault_paths: [PathBuf; 2],
    http_addrs: [String; 2],
    all_peers: Vec<PeerEntry>,
}

/// Starts brand-new joining Nodes `4` and `5` using the previously reserved sockets (or fresh
/// reservations on a transient TOCTOU `AddrInUse` race) before the epoch-1 reshare plan is built.
fn start_joining_nodes(
    dir: &Path,
    chain_id: Checksum256,
    secrets: &[MeshIdentitySecret; 5],
    peers3: &[PeerEntry],
    initial_joining_ports: [ReservedPorts; 2],
) -> StartedJoiningNodes {
    let mut pending_ports = Some(initial_joining_ports);
    let mut last_err = String::new();
    for attempt in 1..=CLUSTER_START_ATTEMPTS {
        let (ports45, peers45) = match pending_ports.take() {
            Some(ports) => {
                let peers = peer_entries_from(4, &ports, &secrets[3..5]);
                (ports, peers)
            }
            None => reserve_committee_from::<2>(4, &secrets[3..5]),
        };
        let p2p_addrs = ports45.each_ref().map(ReservedPorts::p2p_addr);
        let http_addrs = ports45.each_ref().map(ReservedPorts::http_addr);

        let mut all_peers = peers3.to_vec();
        all_peers.extend(peers45);

        let mut cfg_paths = Vec::with_capacity(2);
        let mut vault_paths = Vec::with_capacity(2);
        for idx in 0..2 {
            let (cp, vp) = write_reshare_node_config(
                dir,
                chain_id,
                (idx + 4) as u16,
                3,
                (&p2p_addrs[idx], &http_addrs[idx]),
                &secrets[idx + 3],
                all_peers.clone(),
            );
            cfg_paths.push(cp);
            vault_paths.push(vp);
        }
        let cfg_paths: [PathBuf; 2] = cfg_paths.try_into().expect("two joining configs");
        let vault_paths: [PathBuf; 2] = vault_paths.try_into().expect("two joining vaults");

        match spawn_reserved_nodes(
            ports45,
            4,
            &cfg_paths,
            dir,
            &format!("join-attempt{attempt}"),
        ) {
            Ok(nodes) => {
                return StartedJoiningNodes {
                    nodes,
                    vault_paths,
                    http_addrs,
                    all_peers,
                };
            }
            Err(ReadyError::AddrInUse(detail)) => {
                last_err = detail;
            }
            Err(ReadyError::Fatal(detail)) => panic!("{detail}"),
        }
    }

    panic!(
        "joining MPC nodes 4 & 5 failed to bind after {CLUSTER_START_ATTEMPTS} attempts: {last_err}"
    );
}

fn run_cli_reshare(
    subcmd: &str,
    http_addr: &str,
    plan_path: &Path,
    confirm: bool,
) -> (bool, String) {
    let bin = env!("CARGO_BIN_EXE_antelope-mpc");
    let mut cmd = Command::new(bin);
    cmd.arg(subcmd)
        .arg("--node-url")
        .arg(format!("http://{http_addr}"))
        .arg("--plan")
        .arg(plan_path)
        .env(ADMIN_TOKEN_ENV, ADMIN_TOKEN);
    if confirm {
        cmd.arg("--confirm");
    }
    let out = cmd.output().expect("run antelope-mpc cli");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    (out.status.success(), combined)
}

fn decode_ckd_wire(resp: &SignedResponse) -> CkdEncryptedOutput {
    let ThresholdOutput::CkdBls12381 { output } = &resp.output else {
        panic!("expected CKD output");
    };
    let y_bytes: [u8; 48] = hex::decode(&output.big_y_compressed_hex)
        .unwrap()
        .try_into()
        .unwrap();
    let c_bytes: [u8; 48] = hex::decode(&output.big_c_compressed_hex)
        .unwrap()
        .try_into()
        .unwrap();
    CkdEncryptedOutput {
        big_y: bls12_381::G1Projective::from(
            Option::<bls12_381::G1Affine>::from(bls12_381::G1Affine::from_compressed(&y_bytes))
                .unwrap(),
        ),
        big_c: bls12_381::G1Projective::from(
            Option::<bls12_381::G1Affine>::from(bls12_381::G1Affine::from_compressed(&c_bytes))
                .unwrap(),
        ),
    }
}

#[test]
fn in_process_reshare_2of3_to_3of5_and_3of5_to_2of3_preserves_all_addresses_and_signs_with_new_ops()
{
    let chain_id = Checksum256([0x6d; 32]);
    let coord = Arc::new(Mutex::new(
        MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 2).expect("bootstrap 2-of-3"),
    ));
    let mut server = MpcHttpServer::start("127.0.0.1:0", Arc::clone(&coord)).unwrap();
    let addr = server.local_addr().to_string();

    let caller = Name::from_str("alcoruser").unwrap();
    let eth_tweak = derive_tweak(&chain_id, caller, "ethereum/0");
    let ant_tweak = derive_tweak(&chain_id, caller, "antelope/0");
    let btc_tweak = derive_tweak(&chain_id, caller, "bitcoin/0");
    let sol_tweak = derive_tweak(&chain_id, caller, "solana/0");
    let app_id = derive_app_id(&chain_id, caller, "tee/0");

    // Snapshot epoch-0 root public keys, derived EVM/Solana/Antelope/BTC addresses, and CKD key.
    let (
        orig_k1,
        orig_ed,
        orig_bls,
        orig_eth_addr,
        orig_ant_sec1,
        orig_btc_sec1,
        orig_sol_addr,
        orig_ckd_sym,
    ) = {
        let mut g = coord.lock().unwrap();
        let k1 = g.ecdsa_root_pk();
        let ed = g.ed25519_root_pk();
        let bls = g.bls_root_pk();

        let eth_sec1: [u8; 33] =
            Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&k1, &eth_tweak))
                .try_into()
                .unwrap();
        let eth_addr = eth_address_eip55(&secp256k1_to_eth_address(&eth_sec1).unwrap());
        let ant_sec1: [u8; 33] =
            Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&k1, &ant_tweak))
                .try_into()
                .unwrap();
        let btc_sec1: [u8; 33] =
            Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&k1, &btc_tweak))
                .try_into()
                .unwrap();
        let sol_bytes = derive_ed25519_child_pk(&ed, &sol_tweak)
            .compress()
            .to_bytes();
        let sol_addr = ed25519_to_solana_address(&sol_bytes);

        let eph = CkdEphemeralKeypair::generate().unwrap();
        let (enc, _) = g
            .derive_ckd(&[1, 2], caller, "tee/0", &eph.public, None)
            .unwrap();
        let derived = eph.decrypt_and_verify(&bls, &app_id, &enc).unwrap();
        (
            k1,
            ed,
            bls,
            eth_addr,
            ant_sec1,
            btc_sec1,
            sol_addr,
            derived.symmetric_key,
        )
    };

    // Guard checks on HTTP POST /v1/mpc/reshare: missing confirm & wrong expected_epoch rejected.
    let (c, _) = http_call_with_auth(
        &addr,
        "POST",
        "/v1/mpc/reshare",
        Some(
            r#"{"expected_epoch":0,"new_threshold":3,"new_participants":[1,2,3,4,5],"confirm":false}"#,
        ),
        None,
    );
    assert_eq!(c, 400);
    let (c, _) = http_call_with_auth(
        &addr,
        "POST",
        "/v1/mpc/reshare",
        Some(
            r#"{"expected_epoch":5,"new_threshold":3,"new_participants":[1,2,3,4,5],"confirm":true}"#,
        ),
        None,
    );
    assert_eq!(c, 400);

    // 1. Dynamic reshare 2-of-3 -> 3-of-5 (using only 2 dealers [1, 3]).
    let (c, body) = http_call_with_auth(
        &addr,
        "POST",
        "/v1/mpc/reshare",
        Some(
            r#"{"expected_epoch":0,"dealers":[1,3],"new_threshold":3,"new_participants":[1,2,3,4,5],"confirm":true}"#,
        ),
        None,
    );
    assert_eq!(c, 200, "HTTP reshare 2-of-3 -> 3-of-5 failed: {body}");
    let v: Value = serde_json::from_str(&body).unwrap();
    assert_eq!(v["epoch"], 1);
    assert_eq!(v["threshold"], 3);
    assert_eq!(
        v["domains"]["0_secp256k1"],
        Secp256k1::point_to_hex(&orig_k1)
    );
    assert_eq!(v["domains"]["1_ed25519"], Ed25519::point_to_hex(&orig_ed));
    assert_eq!(
        v["domains"]["2_bls12381_g2"],
        Bls12381G2::point_to_hex(&orig_bls)
    );

    // Replaying expected_epoch=0 MUST be rejected!
    let (c_replay, _) = http_call_with_auth(
        &addr,
        "POST",
        "/v1/mpc/reshare",
        Some(
            r#"{"expected_epoch":0,"new_threshold":3,"new_participants":[1,2,3,4,5],"confirm":true}"#,
        ),
        None,
    );
    assert_eq!(c_replay, 400);

    // Verify all derived addresses unchanged and sign validly with 3-of-5 subsets containing
    // brand-new operators 4 & 5!
    {
        let mut g = coord.lock().unwrap();
        assert_eq!(g.ecdsa_root_pk(), orig_k1);
        assert_eq!(g.ed25519_root_pk(), orig_ed);
        assert_eq!(g.bls_root_pk(), orig_bls);
        // Old 2-of-3 Beaver triple pool was cleared on committee change.
        assert_eq!(g.status().beaver_triple_pairs_available, 0);

        let eth_sec1: [u8; 33] =
            Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&g.ecdsa_root_pk(), &eth_tweak))
                .try_into()
                .unwrap();
        assert_eq!(
            eth_address_eip55(&secp256k1_to_eth_address(&eth_sec1).unwrap()),
            orig_eth_addr
        );
        let ant_sec1: [u8; 33] =
            Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&g.ecdsa_root_pk(), &ant_tweak))
                .try_into()
                .unwrap();
        assert_eq!(ant_sec1, orig_ant_sec1);
        let btc_sec1: [u8; 33] =
            Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(&g.ecdsa_root_pk(), &btc_tweak))
                .try_into()
                .unwrap();
        assert_eq!(btc_sec1, orig_btc_sec1);
        let sol_bytes = derive_ed25519_child_pk(&g.ed25519_root_pk(), &sol_tweak)
            .compress()
            .to_bytes();
        assert_eq!(ed25519_to_solana_address(&sol_bytes), orig_sol_addr);

        let eth_tx = Eip1559Tx {
            chain_id: 1,
            nonce: 7,
            max_priority_fee_per_gas: 1_000_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 21_000,
            to: Some(parse_eth_address(&orig_eth_addr).unwrap()),
            value: 1_000_000,
            data: Vec::new(),
        };
        let eth_hash = eth_tx.signing_hash();
        let sol_tx = SolanaTransferTx {
            from: sol_bytes,
            to: sol_bytes,
            lamports: 42_000,
            recent_blockhash: [0x91; 32],
        };
        let ant_digest: [u8; 32] = Sha3_256::digest(b"alcor-antelope-tx-after-reshare").into();

        // Any 2-of-5 subset MUST fail now that threshold == 3.
        assert!(
            g.sign_ecdsa(&[1, 2], caller, "ethereum/0", &eth_hash, None)
                .is_err()
        );
        assert!(
            g.sign_frost_ed25519(&[4, 5], caller, "solana/0", &sol_tx.message_bytes(), None)
                .is_err()
        );

        // Sign with brand-new operators {1, 4, 5}, {2, 4, 5}, and {3, 4, 5}!
        for subset in [&[1u16, 4, 5][..], &[2, 4, 5][..], &[3, 4, 5][..]] {
            let (ecdsa_sig, _) = g
                .sign_ecdsa(subset, caller, "ethereum/0", &eth_hash, None)
                .expect("3-of-5 ECDSA with new operators");
            eth_tx
                .verify_signed_sender(&ecdsa_sig, &parse_eth_address(&orig_eth_addr).unwrap())
                .unwrap();

            let (sol_sig, _) = g
                .sign_frost_ed25519(subset, caller, "solana/0", &sol_tx.message_bytes(), None)
                .expect("3-of-5 FROST with new operators");
            sol_tx.encode_signed(&sol_sig).unwrap();

            let eph = CkdEphemeralKeypair::generate().unwrap();
            let (enc, _) = g
                .derive_ckd(subset, caller, "tee/0", &eph.public, None)
                .expect("3-of-5 CKD with new operators");
            let dk = eph.decrypt_and_verify(&orig_bls, &app_id, &enc).unwrap();
            assert_eq!(dk.symmetric_key, orig_ckd_sym);
        }

        // Also verify EOSIO-canonical Antelope K1 signing with {2, 4, 5}.
        let (ant_sig, _) = g
            .sign_ecdsa_with_options(
                &[2, 4, 5],
                caller,
                "antelope/0",
                &ant_digest,
                None,
                EcdsaSignOptions {
                    eosio_canonical: true,
                },
            )
            .expect("3-of-5 EOSIO-canonical ECDSA");
        let compact = ant_sig.to_antelope_compact();
        assert!(is_canonical_k1(&compact));
        assert_eq!(
            recover_k1(
                &Checksum256(ant_digest),
                &compact,
                CanonicalCheckMode::EnforceCanonical,
            )
            .unwrap(),
            orig_ant_sec1
        );

        // 2. Dynamic reshare 3-of-5 -> 2-of-3 removing operators 4 and 5!
        let epoch2 = g.reshare_all(&[1, 2, 3], 2, &[1, 2, 3]).unwrap();
        assert_eq!(epoch2, 2);
        assert_eq!(g.ecdsa_root_pk(), orig_k1);
        assert_eq!(g.ed25519_root_pk(), orig_ed);
        assert_eq!(g.bls_root_pk(), orig_bls);

        // Removed operators 4 & 5 are rejected from every signing protocol.
        assert!(
            g.sign_ecdsa(&[1, 4], caller, "ethereum/0", &eth_hash, None)
                .is_err()
        );
        assert!(
            g.sign_frost_ed25519(&[2, 5], caller, "solana/0", &sol_tx.message_bytes(), None)
                .is_err()
        );
        let eph_rm = CkdEphemeralKeypair::generate().unwrap();
        assert!(
            g.derive_ckd(&[3, 4], caller, "tee/0", &eph_rm.public, None)
                .is_err()
        );

        // Surviving 2-of-3 committee signs validly with the exact same root keys!
        let (sig23, _) = g
            .sign_ecdsa(&[2, 3], caller, "ethereum/0", &eth_hash, None)
            .unwrap();
        eth_tx
            .verify_signed_sender(&sig23, &parse_eth_address(&orig_eth_addr).unwrap())
            .unwrap();
    }

    server.shutdown();
}

#[test]
#[allow(clippy::too_many_lines)]
fn five_process_networked_live_reshare_2of3_to_3of5_restart_and_3of5_to_2of3_removal() {
    let dir = std::env::temp_dir().join(format!(
        "antelope-mpc-5node-reshare-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0x8e; 32]);

    // Generate 5 independent pinned Ed25519 node identities, reserve all 10 loopback ports
    // upfront, and spawn the initial 2-of-3 committee (Nodes 1, 2, 3) while keeping Nodes 4 & 5's
    // reserved sockets locked until they join.
    let secrets: [MeshIdentitySecret; 5] =
        std::array::from_fn(|_| MeshIdentitySecret::generate().unwrap());
    let StartedInitialCommittee {
        nodes: [mut n1, mut n2, n3],
        joining_ports,
        cfg_paths,
        vault_paths: init_vault_paths,
        p2p_addrs: init_p2p_addrs,
        http_addrs: init_http_addrs,
        peers3,
    } = start_initial_committee(&dir, chain_id, &secrets);

    let (code, body) = http_call(&init_http_addrs[0], "POST", "/v1/mpc/dkg", Some("{}"));
    assert_eq!(code, 200, "initial 2-of-3 DKG failed: {body}");
    let dkg_json: Value = serde_json::from_str(&body).unwrap();
    let root_k1_hex = dkg_json["domains"]["0_secp256k1"]
        .as_str()
        .unwrap()
        .to_owned();
    let root_ed_hex = dkg_json["domains"]["1_ed25519"]
        .as_str()
        .unwrap()
        .to_owned();
    let root_bls_hex = dkg_json["domains"]["2_bls12381_g2"]
        .as_str()
        .unwrap()
        .to_owned();

    // Record epoch-0 derived EVM EIP-55, Solana Base58, Antelope K1 pubkey, and CKD symmetric key.
    let (c, eth_pk0) = http_call(
        &init_http_addrs[0],
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=alice&path=evm%2F0",
        None,
    );
    assert_eq!(c, 200);
    let eth_pk0_json: Value = serde_json::from_str(&eth_pk0).unwrap();
    let orig_eth_addr = eth_pk0_json["ethereum_address"]
        .as_str()
        .unwrap()
        .to_owned();
    let orig_eth_addr_bytes = parse_eth_address(&orig_eth_addr).unwrap();

    let (c, ant_pk0) = http_call(
        &init_http_addrs[0],
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=alice&path=antelope%2F0",
        None,
    );
    assert_eq!(c, 200);
    let orig_ant_pk_hex =
        serde_json::from_str::<Value>(&ant_pk0).unwrap()["derived_public_key_hex"]
            .as_str()
            .unwrap()
            .to_owned();

    let (c, sol_pk0) = http_call(
        &init_http_addrs[1],
        "GET",
        "/v1/mpc/public_key?domain_id=1&caller=alice&path=sol%2F0",
        None,
    );
    assert_eq!(c, 200);
    let sol_pk0_json: Value = serde_json::from_str(&sol_pk0).unwrap();
    let orig_sol_addr = sol_pk0_json["solana_address"].as_str().unwrap().to_owned();
    let orig_sol_pk: [u8; 32] =
        hex::decode(sol_pk0_json["derived_public_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();

    let eph0 = CkdEphemeralKeypair::generate().unwrap();
    let ckd0_req = serde_json::json!({
        "domain_id": 2,
        "caller": "alice",
        "path": "tee/0",
        "payload_hex": "",
        "ckd_a_g1_hex": hex::encode(bls12_381::G1Affine::from(eph0.public.a_g1).to_compressed()),
        "ckd_a_g2_hex": Bls12381G2::point_to_hex(&eph0.public.a_g2),
    });
    let (c, ckd0_body) = http_call(
        &init_http_addrs[0],
        "POST",
        "/v1/mpc/sign",
        Some(&ckd0_req.to_string()),
    );
    assert_eq!(c, 200, "epoch-0 CKD failed: {ckd0_body}");
    let root_bls_pt = Bls12381G2::point_from_hex(&root_bls_hex).unwrap();
    let app_id = derive_app_id(&chain_id, Name::from_str("alice").unwrap(), "tee/0");
    let orig_ckd_sym = eph0
        .decrypt_and_verify(
            &root_bls_pt,
            &app_id,
            &decode_ckd_wire(&serde_json::from_str(&ckd0_body).unwrap()),
        )
        .unwrap()
        .symmetric_key;

    // Spawn brand-new joining operators 4 and 5 (no vaults yet!).
    let StartedJoiningNodes {
        nodes: [n4, mut n5],
        vault_paths: join_vault_paths,
        http_addrs: join_http_addrs,
        all_peers,
    } = start_joining_nodes(&dir, chain_id, &secrets, &peers3, joining_ports);
    let vault_paths = [
        init_vault_paths[0].clone(),
        init_vault_paths[1].clone(),
        init_vault_paths[2].clone(),
        join_vault_paths[0].clone(),
        join_vault_paths[1].clone(),
    ];
    let http_addrs = [
        init_http_addrs[0].clone(),
        init_http_addrs[1].clone(),
        init_http_addrs[2].clone(),
        join_http_addrs[0].clone(),
        join_http_addrs[1].clone(),
    ];
    assert!(!vault_paths[3].exists() && !vault_paths[4].exists());

    // Build shared TOML reshare plan: 2-of-3 -> 3-of-5 (epoch 0 -> 1).
    let plan1 = ResharePlan {
        target_epoch: 1,
        old_threshold: Some(2),
        dealers: vec![1, 2, 3],
        new_threshold: 3,
        new_peers: all_peers.clone(),
        old_peers: Vec::new(),
        expected_root_keys: Some(ReshareRootKeys {
            ecdsa_hex: root_k1_hex.clone(),
            ed25519_hex: root_ed_hex.clone(),
            bls_hex: root_bls_hex.clone(),
        }),
        confirm: false,
    };
    let plan1_path = dir.join("reshare-epoch1.toml");
    fs::write(&plan1_path, toml::to_string_pretty(&plan1).unwrap()).unwrap();

    // Security guards: unauthenticated (401), unconfirmed CLI, and unarmed execute (400) all fail
    // closed without mutating any vault!
    let vaults_before: Vec<Vec<u8>> = vault_paths[..3]
        .iter()
        .map(|p| fs::read(p).unwrap())
        .collect();
    let (c_unauth, _) = http_call_with_auth(
        &http_addrs[0],
        "POST",
        "/v1/mpc/reshare/arm",
        Some("{}"),
        None,
    );
    assert_eq!(c_unauth, 401);
    let (c_unauth2, _) =
        http_call_with_auth(&http_addrs[0], "POST", "/v1/mpc/reshare", Some("{}"), None);
    assert_eq!(c_unauth2, 401);
    let (ok_noconf, _) = run_cli_reshare("reshare-arm", &http_addrs[0], &plan1_path, false);
    assert!(!ok_noconf, "reshare-arm without --confirm must fail");
    let (ok_unarmed, _) = run_cli_reshare("reshare-exec", &http_addrs[0], &plan1_path, true);
    assert!(!ok_unarmed, "reshare-exec before peers are armed must fail");
    for (p, before) in vault_paths[..3].iter().zip(&vaults_before) {
        assert_eq!(
            &fs::read(p).unwrap(),
            before,
            "vault {p:?} mutated on failed reshare"
        );
    }

    // 1. Arm all 5 nodes via CLI and execute live dynamic reshare 2-of-3 -> 3-of-5!
    for addr in &http_addrs {
        let (ok, out) = run_cli_reshare("reshare-arm", addr, &plan1_path, true);
        assert!(ok, "reshare-arm failed on {addr}: {out}");
    }
    let (ok, out) = run_cli_reshare("reshare-exec", &http_addrs[0], &plan1_path, true);
    assert!(ok, "reshare-exec 2-of-3 -> 3-of-5 failed: {out}");
    let res1: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(res1["reshared"], true);
    assert_eq!(res1["epoch"], 1);
    assert_eq!(res1["new_threshold"], 3);
    assert_eq!(res1["participants"], serde_json::json!([1, 2, 3, 4, 5]));
    assert_eq!(res1["domains"]["0_secp256k1"], root_k1_hex);
    assert_eq!(res1["domains"]["1_ed25519"], root_ed_hex);
    assert_eq!(res1["domains"]["2_bls12381_g2"], root_bls_hex);

    // Replaying the same epoch-1 reshare plan MUST be rejected (epoch guard).
    let (ok_replay, _) = run_cli_reshare("reshare-exec", &http_addrs[0], &plan1_path, true);
    assert!(!ok_replay, "replayed reshare plan must fail");

    // All 5 processes now hold encrypted vaults and report epoch=1, threshold=3, 5 participants,
    // and identical derived addresses!
    for (idx, addr) in http_addrs.iter().enumerate() {
        assert!(
            vault_paths[idx].exists(),
            "node {} missing encrypted vault",
            idx + 1
        );
        let st = wait_for_reachable_peers(addr, &[1, 2, 3, 4, 5]);
        assert!(st.has_keys);
        assert_eq!(st.epoch, 1);
        assert_eq!(st.threshold, 3);
        assert_eq!(st.participants, vec![1, 2, 3, 4, 5]);
        assert_eq!(st.reachable_peers, vec![1, 2, 3, 4, 5]);
    }
    // Check brand-new Node 4 derives bit-for-bit identical EVM & Solana addresses.
    let (c, eth_pk4) = http_call(
        &http_addrs[3],
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=alice&path=evm%2F0",
        None,
    );
    assert_eq!(c, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&eth_pk4).unwrap()["ethereum_address"],
        orig_eth_addr
    );
    let (c, sol_pk4) = http_call(
        &http_addrs[4],
        "GET",
        "/v1/mpc/public_key?domain_id=1&caller=alice&path=sol%2F0",
        None,
    );
    assert_eq!(c, 200);
    assert_eq!(
        serde_json::from_str::<Value>(&sol_pk4).unwrap()["solana_address"],
        orig_sol_addr
    );

    // Generate 3-of-5 networked OT Beaver triples across all 5 processes!
    let (ct, bt) = http_call(
        &http_addrs[3],
        "POST",
        "/v1/mpc/triples",
        Some(r#"{"pairs":2}"#),
    );
    assert_eq!(ct, 200, "3-of-5 OT triple generation failed: {bt}");

    // Kill old Nodes 1 & 2 -> sign ALL 3 domains using ONLY {3, 4, 5} (two brand-new operators!).
    n1.stop();
    n2.stop();

    let eth_tx = Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 1,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 21_000,
        to: Some(orig_eth_addr_bytes),
        value: 50_000,
        data: Vec::new(),
    };
    let eth_req = serde_json::json!({
        "domain_id": 0,
        "caller": "alice",
        "path": "evm/0",
        "payload_hex": hex::encode(eth_tx.signing_hash()),
    });
    let (c, body) = http_call(
        &http_addrs[3],
        "POST",
        "/v1/mpc/sign",
        Some(&eth_req.to_string()),
    );
    assert_eq!(c, 200, "3-of-5 ECDSA with {{3,4,5}} failed: {body}");
    let signed_eth: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(signed_eth.epoch, 1);
    assert_eq!(signed_eth.signers, vec![3, 4, 5]);
    if let ThresholdOutput::EcdsaSecp256k1 { signature, .. } = &signed_eth.output {
        eth_tx
            .verify_signed_sender(signature, &orig_eth_addr_bytes)
            .unwrap();
    } else {
        panic!("expected ECDSA output");
    }

    // Solana FROST Ed25519 signature by {3, 4, 5}.
    let sol_tx = SolanaTransferTx {
        from: orig_sol_pk,
        to: orig_sol_pk,
        lamports: 10_000,
        recent_blockhash: [0x55; 32],
    };
    let sol_req = serde_json::json!({
        "domain_id": 1,
        "caller": "alice",
        "path": "sol/0",
        "payload_hex": hex::encode(sol_tx.message_bytes()),
    });
    let (c, body) = http_call(
        &http_addrs[3],
        "POST",
        "/v1/mpc/sign",
        Some(&sol_req.to_string()),
    );
    assert_eq!(c, 200, "3-of-5 FROST with {{3,4,5}} failed: {body}");
    let signed_sol: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(signed_sol.signers, vec![3, 4, 5]);
    if let ThresholdOutput::FrostEd25519 { signature, .. } = &signed_sol.output {
        sol_tx.encode_signed(signature).unwrap();
    } else {
        panic!("expected FROST output");
    }

    // BLS12-381 CKD by {3, 4, 5} recovers the EXACT same symmetric key as epoch 0!
    let eph1 = CkdEphemeralKeypair::generate().unwrap();
    let ckd1_req = serde_json::json!({
        "domain_id": 2,
        "caller": "alice",
        "path": "tee/0",
        "payload_hex": "",
        "ckd_a_g1_hex": hex::encode(bls12_381::G1Affine::from(eph1.public.a_g1).to_compressed()),
        "ckd_a_g2_hex": Bls12381G2::point_to_hex(&eph1.public.a_g2),
    });
    let (c, ckd1_body) = http_call(
        &http_addrs[3],
        "POST",
        "/v1/mpc/sign",
        Some(&ckd1_req.to_string()),
    );
    assert_eq!(c, 200, "3-of-5 CKD with {{3,4,5}} failed: {ckd1_body}");
    let signed_ckd1: SignedResponse = serde_json::from_str(&ckd1_body).unwrap();
    assert_eq!(signed_ckd1.signers, vec![3, 4, 5]);
    let post_ckd_sym = eph1
        .decrypt_and_verify(&root_bls_pt, &app_id, &decode_ckd_wire(&signed_ckd1))
        .unwrap()
        .symmetric_key;
    assert_eq!(post_ckd_sym, orig_ckd_sym);

    // 2. VAULT RESTART RECOVERY: restart Nodes 1 & 2 using their ORIGINAL 2-of-3 TOML configs!
    //    Their encrypted vaults must restore the reshared 3-of-5 committee automatically.
    n1 = restart_node(&cfg_paths[0], &dir, 1, &init_p2p_addrs[0], &http_addrs[0]);
    n2 = restart_node(&cfg_paths[1], &dir, 2, &init_p2p_addrs[1], &http_addrs[1]);
    let st1 = wait_for_reachable_peers(&http_addrs[0], &[1, 2, 3, 4, 5]);
    assert_eq!(st1.epoch, 1);
    assert_eq!(st1.threshold, 3);
    assert_eq!(st1.participants, vec![1, 2, 3, 4, 5]);
    assert_eq!(st1.reachable_peers, vec![1, 2, 3, 4, 5]);

    // EOSIO-canonical Antelope K1 signature led by brand-new operator Node 5 across the live
    // 3-of-5 committee (with Nodes 1 & 2 online so canonical retries can replenish OT triples
    // on demand without hitting offline peers) recovers the exact epoch-0 derived K1 pubkey.
    let ant_digest = [0xc3u8; 32];
    let ant_req = serde_json::json!({
        "domain_id": 0,
        "caller": "alice",
        "path": "antelope/0",
        "payload_hex": hex::encode(ant_digest),
        "eosio_canonical": true,
    });
    let (c, body) = http_call(
        &http_addrs[4],
        "POST",
        "/v1/mpc/sign",
        Some(&ant_req.to_string()),
    );
    assert_eq!(c, 200, "3-of-5 EOSIO-canonical ECDSA failed: {body}");
    let signed_ant: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(signed_ant.epoch, 1);
    assert_eq!(signed_ant.signers.len(), 3);
    assert!(signed_ant.signers.iter().all(|id| (1..=5).contains(id)));
    let ThresholdOutput::EcdsaSecp256k1 {
        antelope_compact_hex,
        ..
    } = &signed_ant.output
    else {
        panic!("expected ECDSA output");
    };
    let compact: [u8; 65] = hex::decode(antelope_compact_hex)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(is_canonical_k1(&compact));
    assert_eq!(
        hex::encode(
            recover_k1(
                &Checksum256(ant_digest),
                &compact,
                CanonicalCheckMode::EnforceCanonical,
            )
            .unwrap()
        ),
        orig_ant_pk_hex
    );

    // 3. LIVE REMOVAL RESHARE (3-of-5 -> 2-of-3, epoch 1 -> 2):
    //    Kill Node 5 (simulating an offline departed operator) while Node 4 stays online;
    //    surviving dealers {1, 2, 3} reshare to 2-of-3 without needing 4 or 5!
    n5.stop();
    let plan2 = ResharePlan {
        target_epoch: 2,
        old_threshold: Some(3),
        dealers: vec![1, 2, 3],
        new_threshold: 2,
        new_peers: peers3.clone(),
        old_peers: Vec::new(),
        expected_root_keys: Some(ReshareRootKeys {
            ecdsa_hex: root_k1_hex.clone(),
            ed25519_hex: root_ed_hex.clone(),
            bls_hex: root_bls_hex.clone(),
        }),
        confirm: false,
    };
    let plan2_path = dir.join("reshare-epoch2.toml");
    fs::write(&plan2_path, toml::to_string_pretty(&plan2).unwrap()).unwrap();
    for addr in &http_addrs[..3] {
        let (ok, out) = run_cli_reshare("reshare-arm", addr, &plan2_path, true);
        assert!(ok, "epoch-2 reshare-arm failed on {addr}: {out}");
    }
    let (ok, out) = run_cli_reshare("reshare-exec", &http_addrs[0], &plan2_path, true);
    assert!(ok, "epoch-2 reshare-exec 3-of-5 -> 2-of-3 failed: {out}");
    let res2: Value = serde_json::from_str(&out).unwrap();
    assert_eq!(res2["epoch"], 2);
    assert_eq!(res2["new_threshold"], 2);
    assert_eq!(res2["participants"], serde_json::json!([1, 2, 3]));
    assert_eq!(res2["domains"]["0_secp256k1"], root_k1_hex);
    assert_eq!(res2["domains"]["1_ed25519"], root_ed_hex);
    assert_eq!(res2["domains"]["2_bls12381_g2"], root_bls_hex);

    // Removed Node 4 (still running with its old epoch-1 share) is now locked out:
    // - Nodes 1..=3 dropped Node 4 from their AMPC01 allowlist,
    // - Node 4 cannot reach a 3-of-5 quorum on epoch 1 -> signing fails!
    let (c_rm, rm_body) = http_call(
        &http_addrs[3],
        "POST",
        "/v1/mpc/sign",
        Some(&sol_req.to_string()),
    );
    assert_eq!(
        c_rm, 400,
        "removed Node 4 must not be able to sign: {rm_body}"
    );
    let (c_st4, st4_body) = http_call(&http_addrs[3], "GET", "/v1/mpc/status", None);
    assert_eq!(c_st4, 200);
    let st4: NetNodeStatus = serde_json::from_str(&st4_body).unwrap();
    assert_eq!(
        st4.reachable_peers,
        vec![4],
        "surviving committee 1..=3 must reject AMPC01 connections from removed Node 4"
    );

    // Surviving 2-of-3 committee generates fresh triples, kills Node 2, and signs with {1, 3}!
    let (ct2, bt2) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/triples",
        Some(r#"{"pairs":1}"#),
    );
    assert_eq!(ct2, 200, "post-removal 2-of-3 triples failed: {bt2}");
    n2.stop();
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/sign",
        Some(&eth_req.to_string()),
    );
    assert_eq!(c, 200, "post-removal 2-of-3 {{1,3}} ECDSA failed: {body}");
    let r_final: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(r_final.epoch, 2);
    assert_eq!(r_final.signers, vec![1, 3]);
    if let ThresholdOutput::EcdsaSecp256k1 { signature, .. } = &r_final.output {
        eth_tx
            .verify_signed_sender(signature, &orig_eth_addr_bytes)
            .unwrap();
    } else {
        panic!("expected ECDSA output");
    }

    drop(n1);
    drop(n2);
    drop(n3);
    drop(n4);
    drop(n5);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reserve_five_node_committee_ports_are_distinct_and_child_exit_fails_fast_with_stderr() {
    let secrets: [MeshIdentitySecret; 5] =
        std::array::from_fn(|_| MeshIdentitySecret::generate().unwrap());
    let (ports, peers) = reserve_committee(&secrets);
    assert_eq!(peers.len(), 5);

    let mut unique_addrs = HashSet::new();
    for (idx, pair) in ports.iter().enumerate() {
        let p2p = pair.p2p_addr();
        let http = pair.http_addr();
        assert_eq!(peers[idx].participant_id, (idx + 1) as u16);
        assert_eq!(peers[idx].addr, p2p);
        assert!(unique_addrs.insert(p2p));
        assert!(unique_addrs.insert(http));
    }
    assert_eq!(
        unique_addrs.len(),
        10,
        "5-node committee reservation must yield 10 distinct loopback sockets"
    );

    let dir = std::env::temp_dir().join(format!(
        "antelope-mpc-5node-bind-race-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    // 1. Release node 1's HTTP listener while keeping its P2P listener bound so the child hits a
    //    real OS `AddrInUse` on `p2p_listen`; `wait_for_http` must fail fast with captured stderr.
    let [p0, p1, p2, p3, p4] = ports;
    let p2p_addr = p0.p2p_addr();
    let http_addr = p0.http_addr();
    let ReservedPorts {
        p2p: hold_p2p,
        http: free_http,
    } = p0;
    drop(free_http);

    let (cfg_path, _) = write_reshare_node_config(
        &dir,
        Checksum256([0x8f; 32]),
        1,
        3,
        (&p2p_addr, &http_addr),
        &secrets[0],
        peers,
    );

    let started = Instant::now();
    let mut child = spawn_node(&cfg_path, dir.join("node1-p2p-race.stderr.log"));
    let res = wait_for_http(&mut child, &p2p_addr, &http_addr);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "p2p bind race detection should fail fast, took {:?}",
        started.elapsed()
    );
    match res {
        Err(ReadyError::AddrInUse(detail)) => {
            assert!(detail.contains("bind p2p_listen"), "{detail}");
        }
        Err(ReadyError::Fatal(detail)) => panic!("expected AddrInUse, got Fatal: {detail}"),
        Ok(()) => panic!("expected AddrInUse when P2P port is already bound"),
    }
    drop(child);

    // 2. Non-bind early child exit (invalid config) must also fail fast with `Fatal` and captured
    //    stderr diagnostics rather than hanging 15s or misclassifying as `AddrInUse`.
    let bad_cfg_path = dir.join("node1-invalid.toml");
    fs::write(&bad_cfg_path, "not valid toml = [[[\n").unwrap();
    let started_bad = Instant::now();
    let mut bad_child = spawn_node(&bad_cfg_path, dir.join("node1-invalid.stderr.log"));
    let bad_res = wait_for_http(&mut bad_child, &p2p_addr, &http_addr);
    assert!(
        started_bad.elapsed() < Duration::from_secs(5),
        "fatal child exit detection should fail fast, took {:?}",
        started_bad.elapsed()
    );
    match bad_res {
        Err(ReadyError::Fatal(detail)) => {
            assert!(
                detail.contains("invalid node config TOML"),
                "expected captured stderr diagnostic in Fatal error, got:\n{detail}"
            );
        }
        Err(ReadyError::AddrInUse(detail)) => {
            panic!("expected Fatal for invalid config, got AddrInUse: {detail}")
        }
        Ok(()) => panic!("expected Fatal for invalid config"),
    }

    drop(bad_child);
    drop(hold_p2p);
    drop([p1, p2, p3, p4]);
    let _ = fs::remove_dir_all(&dir);
}
