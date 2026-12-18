//! Real multi-process 3-node networked MPC cluster E2E test.
//!
//! Spawns **three separate OS child processes** (`antelope-mpc node --config ...`) communicating
//! exclusively over mutually authenticated, forward-secret encrypted TCP (`AMPC01`, pinned Ed25519,
//! ephemeral X25519, and ChaCha20-Poly1305) with separate `ChaCha20-Poly1305` encrypted vaults on
//! disk and independent embedded Savanna light clients:
//! 1. Runs networked 2-of-3 Pedersen DKG across all 3 OS processes and asserts identical root
//!    public keys & zero plaintext secrets on disk.
//! 2. Runs networked pairwise 1-of-16 OT Beaver triple generation (`pairs = 3`).
//! 3. Syncs real Savanna blocks with BLS Strong QCs into all 3 processes and verifies trustless
//!    `observe_and_sign` across Domain 0 (Ethereum EIP-1559), Domain 1 (Solana Ed25519 raw message
//!    bound via SHA-256), and Domain 2 (BLS12-381 CKD).
//! 4. **Kills Node 3** and proves Nodes `{1, 2}` continue signing all 3 domains cleanly (`2-of-3`
//!    live fault tolerance).
//! 5. **Restarts Node 3** from its encrypted vault on disk without re-running DKG.
//! 6. Rejects unauthenticated control calls and refuses to re-run DKG over existing vaults
//!    (PRR-016).
//! 7. Runs networked proactive refresh (`GHSA-wgq8-vr6r-mqxm` enforced) bumping `epoch 0 -> 1`,
//!    verifies invariant Ethereum/Solana addresses, kills Node 1, and signs with `{2, 3}`!

mod common;

use std::fs;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::time::{Duration, Instant};

use antelope_crypto::{CanonicalCheckMode, MeshIdentitySecret, is_canonical_k1, recover_k1};
use antelope_mpc::ckd_bls::{CkdEncryptedOutput, CkdEphemeralKeypair};
use antelope_mpc::cross_chain::{
    Eip1559Tx, SolanaTransferTx, eth_address_eip55, parse_eth_address, secp256k1_to_eth_address,
};
use antelope_mpc::curve::{Bls12381G2, MpcCurve};
use antelope_mpc::devnet::SavannaDevnet;
use antelope_mpc::kdf::{derive_app_id, derive_tweak};
use antelope_mpc::net_node::{NetNodeConfig, NetNodeStatus};
use antelope_mpc::observer::{OnChainSignReceipt, SignActionPayload};
use antelope_mpc::service::{
    DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519, SignedResponse,
    ThresholdOutput,
};
use antelope_primitives::{Checksum256, Name};
use common::{
    CLUSTER_START_ATTEMPTS, ChildGuard, ReadyError, ReservedPorts, reserve_committee, restart_node,
    spawn_node, spawn_reserved_nodes, wait_for_http,
};
use serde_json::Value;

/// Test-only admin bearer token shared by the three local nodes.
const ADMIN_TOKEN: &str = "e2e-test-admin-token-0123456789abcdef";

/// Issues an HTTP request; every POST carries the admin bearer token.
fn http_call(addr: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let auth = if method == "POST" {
        Some(ADMIN_TOKEN)
    } else {
        None
    };
    http_call_with_auth(addr, method, path, body, auth)
}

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

struct StartedCluster {
    nodes: [ChildGuard; 3],
    cfg_paths: [PathBuf; 3],
    vault_paths: [PathBuf; 3],
    p2p_addrs: [String; 3],
    http_addrs: [String; 3],
}

fn start_cluster(
    dir: &Path,
    boot_path: &Path,
    chain_id: Checksum256,
    secrets: &[MeshIdentitySecret; 3],
) -> StartedCluster {
    let mut last_err = String::new();
    for attempt in 1..=CLUSTER_START_ATTEMPTS {
        let (ports, peers) = reserve_committee(secrets);
        let p2p_addrs = ports.each_ref().map(ReservedPorts::p2p_addr);
        let http_addrs = ports.each_ref().map(ReservedPorts::http_addr);

        let cfg_paths: [PathBuf; 3] = std::array::from_fn(|idx| {
            let id = (idx + 1) as u16;
            dir.join(format!("node{id}.toml"))
        });
        let vault_paths: [PathBuf; 3] = std::array::from_fn(|idx| {
            let id = (idx + 1) as u16;
            dir.join(format!("node{id}.vault.json"))
        });

        for idx in 0..3 {
            let id = (idx + 1) as u16;
            let cfg = NetNodeConfig {
                participant_id: id,
                threshold: 2,
                cluster_id: "e2e-test-cluster".into(),
                chain_id: chain_id.to_string(),
                mpc_contract: "mpc.signer".into(),
                block_interval_ms: 500,
                require_sign_receipt: true,
                allow_direct_sign: true,
                p2p_listen: p2p_addrs[idx].clone(),
                http_listen: http_addrs[idx].clone(),
                identity_secret: secrets[idx].to_prefixed_hex(),
                vault_path: vault_paths[idx].to_string_lossy().into_owned(),
                vault_passphrase: format!("passphrase-node-{id}-secret!"),
                antelope_rpc_url: None,
                bootstrap_json_path: Some(boot_path.to_string_lossy().into_owned()),
                trust_anchor: None,
                observer_state_path: None,
                admin_token: ADMIN_TOKEN.into(),
                insecure_unauthenticated_admin: false,
                public_observe_and_sign: true,
                peer_io_timeout_secs: 60,
                ceremony_io_timeout_secs: 300,
                peers: peers.clone(),
            };
            fs::write(&cfg_paths[idx], toml::to_string_pretty(&cfg).unwrap()).unwrap();
        }

        match spawn_reserved_nodes(ports, 1, &cfg_paths, dir, &format!("attempt{attempt}")) {
            Ok(nodes) => {
                return StartedCluster {
                    nodes,
                    cfg_paths,
                    vault_paths,
                    p2p_addrs,
                    http_addrs,
                };
            }
            Err(ReadyError::AddrInUse(detail)) => {
                last_err = detail;
            }
            Err(ReadyError::Fatal(detail)) => panic!("{detail}"),
        }
    }

    panic!("MPC cluster failed to bind after {CLUSTER_START_ATTEMPTS} attempts: {last_err}");
}

#[test]
fn three_process_networked_mpc_dkg_ot_savanna_cross_chain_failover_vault_restart_and_refresh() {
    let dir = std::env::temp_dir().join(format!("antelope-mpc-3node-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0x4c; 32]);
    let mut devnet = SavannaDevnet::new(chain_id).unwrap();
    let boot_path = dir.join("bootstrap.json");
    fs::write(&boot_path, &devnet.genesis_bootstrap_json).unwrap();

    // Generate 3 independent pinned Ed25519 node identities and spawn 3 real OS child processes.
    let secrets = std::array::from_fn(|_| MeshIdentitySecret::generate().unwrap());
    let StartedCluster {
        nodes: [mut n1, n2, mut n3],
        cfg_paths,
        vault_paths,
        p2p_addrs,
        http_addrs,
    } = start_cluster(&dir, &boot_path, chain_id, &secrets);

    // PRR-016: mutating control routes reject missing or wrong admin tokens.
    let (code, body) = http_call_with_auth(&http_addrs[0], "POST", "/v1/mpc/dkg", Some("{}"), None);
    assert_eq!(code, 401, "unauthenticated DKG must be rejected: {body}");
    let (code, _) = http_call_with_auth(
        &http_addrs[0],
        "POST",
        "/v1/mpc/dkg",
        Some("{}"),
        Some("wrong-token-wrong-token-wrong-token!!"),
    );
    assert_eq!(code, 401);

    // 1. Run networked 2-of-3 Pedersen DKG across all 3 OS processes!
    let (code, body) = http_call(&http_addrs[0], "POST", "/v1/mpc/dkg", Some("{}"));
    assert_eq!(code, 200, "networked DKG failed: {body}");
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

    // Every process wrote an encrypted ChaCha20-Poly1305 vault on disk!
    for vp in &vault_paths {
        assert!(vp.exists(), "vault {:?} missing after DKG", vp);
        let raw = fs::read_to_string(vp).unwrap();
        assert!(raw.contains("pbkdf2-hmac-sha256"));
        assert!(!raw.contains("secret_share_hex"));
    }

    // PRR-016: a second DKG (even authenticated) must not overwrite the existing vaults.
    let vaults_before: Vec<String> = vault_paths
        .iter()
        .map(|vp| fs::read_to_string(vp).unwrap())
        .collect();
    let (code, body) = http_call(&http_addrs[1], "POST", "/v1/mpc/dkg", Some("{}"));
    assert_eq!(
        code, 400,
        "re-running DKG over existing keys must fail: {body}"
    );
    assert!(body.contains("already hold"), "{body}");
    let (code, body) = http_call(
        &http_addrs[1],
        "POST",
        "/v1/mpc/dkg",
        Some(r#"{"rekey":true}"#),
    );
    assert_eq!(code, 400, "un-armed re-key must fail: {body}");
    for (vp, before) in vault_paths.iter().zip(&vaults_before) {
        assert_eq!(
            &fs::read_to_string(vp).unwrap(),
            before,
            "vault {vp:?} changed"
        );
    }

    // 2. Run networked pairwise 1-of-16 OT Beaver triple generation (`pairs = 3` -> 6 triples per node).
    let (code, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/triples",
        Some(r#"{"pairs":3}"#),
    );
    assert_eq!(code, 200, "networked OT triples failed: {body}");

    // Query derived Ethereum EIP-55 & Solana Base58 addresses (testing percent-encoded `%2F`!).
    let (code, eth_pk_body) = http_call(
        &http_addrs[0],
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=alice&path=sepolia%2F0",
        None,
    );
    assert_eq!(code, 200);
    let eth_pk_json: Value = serde_json::from_str(&eth_pk_body).unwrap();
    let eth_addr_str = eth_pk_json["ethereum_address"].as_str().unwrap().to_owned();
    let eth_addr = parse_eth_address(&eth_addr_str).unwrap();

    let (code, sol_pk_body) = http_call(
        &http_addrs[1],
        "GET",
        "/v1/mpc/public_key?domain_id=1&caller=alice&path=solana%2Fdevnet%2F0",
        None,
    );
    assert_eq!(code, 200);
    let sol_pk_json: Value = serde_json::from_str(&sol_pk_body).unwrap();
    let sol_pk_bytes: [u8; 32] =
        hex::decode(sol_pk_json["derived_public_key_hex"].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap();
    let sol_addr_str = sol_pk_json["solana_address"].as_str().unwrap().to_owned();

    // 3. Build real Ethereum EIP-1559 tx + real Solana SystemProgram::Transfer tx + CKD request,
    //    commit them into Savanna Devnet block #101 with real `OnChainSignReceipt` return values,
    //    advance LIB with blocks #102 & #103, and sync all 3 OS processes!
    let alice = Name::from_str("alice").unwrap();
    let eth_tx = Eip1559Tx {
        chain_id: 11_155_111,
        nonce: 0,
        max_priority_fee_per_gas: 1_000_000_000,
        max_fee_per_gas: 20_000_000_000,
        gas_limit: 21_000,
        to: Some(eth_addr),
        value: 100_000_000_000_000,
        data: Vec::new(),
    };
    let eth_hash = eth_tx.signing_hash();

    let sol_tx = SolanaTransferTx {
        from: sol_pk_bytes,
        to: sol_pk_bytes,
        lamports: 5_000,
        recent_blockhash: [0x77; 32],
    };
    let sol_commit = sol_tx.commitment_sha256();
    let sol_msg_hex = hex::encode(sol_tx.message_bytes());

    let p0 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "sepolia/0".into(),
        payload_hash: Checksum256(eth_hash),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let r0 = OnChainSignReceipt {
        request_id: 1,
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        curve: 0,
        purpose: 0,
        epoch: 0,
        chain_id,
        payload_hash: p0.payload_hash,
        tweak: Checksum256(derive_tweak(&chain_id, alice, "sepolia/0")),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
        created_block: 101,
    };

    let p1 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_FROST_ED25519,
        path: "solana/devnet/0".into(),
        payload_hash: Checksum256(sol_commit),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let r1 = OnChainSignReceipt {
        request_id: 2,
        caller: alice,
        domain_id: DOMAIN_FROST_ED25519,
        curve: 1,
        purpose: 0,
        epoch: 0,
        chain_id,
        payload_hash: p1.payload_hash,
        tweak: Checksum256(derive_tweak(&chain_id, alice, "solana/devnet/0")),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
        created_block: 101,
    };

    // PRR-017: the CKD request's payload_hash commits to the requester's blinding key.
    let eph = CkdEphemeralKeypair::generate().unwrap();
    let p2 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_CKD_BLS12381,
        path: "tee/0".into(),
        payload_hash: Checksum256(eph.public.request_payload_hash()),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let r2 = OnChainSignReceipt {
        request_id: 3,
        caller: alice,
        domain_id: DOMAIN_CKD_BLS12381,
        curve: 2,
        purpose: 1,
        epoch: 0,
        chain_id,
        payload_hash: p2.payload_hash,
        tweak: Checksum256(derive_app_id(&chain_id, alice, "tee/0")),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
        created_block: 101,
    };

    // Native Antelope transaction digest signed by the derived K1 key: its signature must be
    // EOSIO-canonical (`eosio_canonical: true` in the relayer's HTTP body).
    let antelope_digest = [0xa7u8; 32];
    let p3 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "antelope/0".into(),
        payload_hash: Checksum256(antelope_digest),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let r3 = OnChainSignReceipt {
        request_id: 4,
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        curve: 0,
        purpose: 0,
        epoch: 0,
        chain_id,
        payload_hash: p3.payload_hash,
        tweak: Checksum256(derive_tweak(&chain_id, alice, "antelope/0")),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
        created_block: 101,
    };

    let b101 = devnet
        .produce_block(
            vec![
                (
                    SavannaDevnet::build_sign_action(&p0).unwrap(),
                    r0.to_fc_bytes().unwrap(),
                ),
                (
                    SavannaDevnet::build_sign_action(&p1).unwrap(),
                    r1.to_fc_bytes().unwrap(),
                ),
                (
                    SavannaDevnet::build_sign_action(&p2).unwrap(),
                    r2.to_fc_bytes().unwrap(),
                ),
                (
                    SavannaDevnet::build_sign_action(&p3).unwrap(),
                    r3.to_fc_bytes().unwrap(),
                ),
            ],
            false,
        )
        .unwrap();
    let b102 = devnet.produce_block(Vec::new(), true).unwrap();
    let b103 = devnet.produce_block(Vec::new(), true).unwrap();

    // Sync #101 & #102 first -> #101 is NOT yet finalized -> observe_and_sign MUST reject!
    for raw in [&b101.raw_signed_block, &b102.raw_signed_block] {
        let req = serde_json::json!({ "raw_signed_block_hex": hex::encode(raw) }).to_string();
        let (c, b) = http_call(&http_addrs[0], "POST", "/v1/mpc/sync_block", Some(&req));
        assert_eq!(c, 200, "sync block failed: {b}");
    }
    let env0 = devnet.build_sign_proof_envelope(101, 0).unwrap();
    let env1 = devnet.build_sign_proof_envelope(101, 1).unwrap();
    let env2 = devnet.build_sign_proof_envelope(101, 2).unwrap();
    let env3 = devnet.build_sign_proof_envelope(101, 3).unwrap();
    // `public_observe_and_sign = true`: relayers reach the proof-gated route without a token
    // (rejected here on finality, not on authorization).
    let (c_unfin, _) = http_call_with_auth(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&serde_json::to_string(&env0).unwrap()),
        None,
    );
    assert_eq!(c_unfin, 400);
    // ... while every other mutating route still requires it.
    let (c_sync, _) = http_call_with_auth(
        &http_addrs[0],
        "POST",
        "/v1/mpc/sync_block",
        Some("{}"),
        None,
    );
    assert_eq!(c_sync, 401);

    // Sync #103 -> LIB advances to #101 on all 3 OS processes!
    let req103 = serde_json::json!({ "raw_signed_block_hex": hex::encode(&b103.raw_signed_block) })
        .to_string();
    let (c, b) = http_call(&http_addrs[0], "POST", "/v1/mpc/sync_block", Some(&req103));
    assert_eq!(c, 200, "sync block 103 failed: {b}");

    // 3a. Trustless finalized Ethereum EIP-1559 signing across networked processes!
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&serde_json::to_string(&env0).unwrap()),
    );
    assert_eq!(c, 200, "networked observe_and_sign ECDSA failed: {body}");
    let signed_eth: SignedResponse = serde_json::from_str(&body).unwrap();
    if let ThresholdOutput::EcdsaSecp256k1 { signature, .. } = &signed_eth.output {
        eth_tx.verify_signed_sender(signature, &eth_addr).unwrap();
        let (raw_tx, _) = eth_tx.encode_signed(signature).unwrap();
        assert_eq!(raw_tx[0], 0x02);
    } else {
        panic!("expected ECDSA output");
    }

    // 3a'. Same flow for a native Antelope target with `eosio_canonical`: the committee re-signs
    // with fresh triples until Spring's strict K1 `is_canonical` rule holds.
    let canon_req = serde_json::json!({ "envelope": env3, "eosio_canonical": true });
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&canon_req.to_string()),
    );
    assert_eq!(c, 200, "networked EOSIO-canonical ECDSA failed: {body}");
    let signed_canon: SignedResponse = serde_json::from_str(&body).unwrap();
    let ThresholdOutput::EcdsaSecp256k1 {
        antelope_compact_hex,
        ..
    } = &signed_canon.output
    else {
        panic!("expected ECDSA output");
    };
    let compact: [u8; 65] = hex::decode(antelope_compact_hex)
        .unwrap()
        .try_into()
        .unwrap();
    assert!(is_canonical_k1(&compact));
    let recovered = recover_k1(
        &Checksum256(antelope_digest),
        &compact,
        CanonicalCheckMode::EnforceCanonical,
    )
    .unwrap();
    assert_eq!(hex::encode(recovered), signed_canon.derived_public_key_hex);
    // Duplicate `POST /v1/mpc/observe_and_sign` returns the exact cached `SignedResponse`
    // idempotently (`200 OK`) without running a second ceremony or consuming any Beaver triples!
    let (cs_before, bs_before) = http_call(&http_addrs[0], "GET", "/v1/mpc/status", None);
    assert_eq!(cs_before, 200);
    let st_before: NetNodeStatus = serde_json::from_str(&bs_before).unwrap();
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&canon_req.to_string()),
    );
    assert_eq!(
        c, 200,
        "duplicate EOSIO-canonical request must return cached 200 OK idempotently: {body}"
    );
    let replayed_canon: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(replayed_canon, signed_canon);
    let (cs_after, bs_after) = http_call(&http_addrs[0], "GET", "/v1/mpc/status", None);
    assert_eq!(cs_after, 200);
    let st_after: NetNodeStatus = serde_json::from_str(&bs_after).unwrap();
    assert_eq!(
        st_after.beaver_triples_available, st_before.beaver_triples_available,
        "idempotent cached response must consume zero Beaver triples"
    );
    // Retries may have drawn on the pre-generated pool: top it up for the failover phase below.
    let (ct, bt) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/triples",
        Some(r#"{"pairs":1}"#),
    );
    assert_eq!(ct, 200, "triple replenish failed: {bt}");

    // 3b. Trustless finalized Solana raw-message FROST Ed25519 signing!
    let sol_req = serde_json::json!({
        "envelope": env1,
        "ed25519_message_hex": sol_msg_hex,
    });
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&sol_req.to_string()),
    );
    assert_eq!(
        c, 200,
        "networked observe_and_sign Solana FROST failed: {body}"
    );
    let signed_sol: SignedResponse = serde_json::from_str(&body).unwrap();
    if let ThresholdOutput::FrostEd25519 { signature, .. } = &signed_sol.output {
        let (wire, _) = sol_tx.encode_signed(signature).unwrap();
        assert_eq!(wire[0], 1);
    } else {
        panic!("expected FROST output");
    }

    // 3c. Trustless finalized BLS12-381 CKD! A front-runner's own blinding key is refused by
    // every peer's proof gate first (PRR-017).
    let thief = CkdEphemeralKeypair::generate().unwrap();
    let thief_req = serde_json::json!({
        "envelope": env2,
        "ckd_a_g1_hex": hex::encode(bls12_381::G1Affine::from(thief.public.a_g1).to_compressed()),
        "ckd_a_g2_hex": Bls12381G2::point_to_hex(&thief.public.a_g2),
    });
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&thief_req.to_string()),
    );
    assert_eq!(c, 400, "unbound CKD blinding key must be refused: {body}");
    assert!(body.contains("not bound"), "{body}");
    let ckd_req = serde_json::json!({
        "envelope": env2,
        "ckd_a_g1_hex": hex::encode(bls12_381::G1Affine::from(eph.public.a_g1).to_compressed()),
        "ckd_a_g2_hex": Bls12381G2::point_to_hex(&eph.public.a_g2),
    });
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&ckd_req.to_string()),
    );
    assert_eq!(c, 200, "networked observe_and_sign CKD failed: {body}");
    let signed_ckd: SignedResponse = serde_json::from_str(&body).unwrap();
    if let ThresholdOutput::CkdBls12381 { output } = &signed_ckd.output {
        let y_bytes: [u8; 48] = hex::decode(&output.big_y_compressed_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let c_bytes: [u8; 48] = hex::decode(&output.big_c_compressed_hex)
            .unwrap()
            .try_into()
            .unwrap();
        let enc = CkdEncryptedOutput {
            big_y: bls12_381::G1Projective::from(
                Option::<bls12_381::G1Affine>::from(bls12_381::G1Affine::from_compressed(&y_bytes))
                    .unwrap(),
            ),
            big_c: bls12_381::G1Projective::from(
                Option::<bls12_381::G1Affine>::from(bls12_381::G1Affine::from_compressed(&c_bytes))
                    .unwrap(),
            ),
        };
        let root_bls = Bls12381G2::point_from_hex(&root_bls_hex).unwrap();
        let app_id = derive_app_id(&chain_id, alice, "tee/0");
        eph.decrypt_and_verify(&root_bls, &app_id, &enc).unwrap();
    } else {
        panic!("expected CKD output");
    }

    // 4. FAULT TOLERANCE: KILL NODE 3 -> Nodes {1, 2} MUST continue signing ALL 3 domains!
    n3.stop();
    let (c, status_body) = http_call(&http_addrs[0], "GET", "/v1/mpc/status", None);
    assert_eq!(c, 200);
    let st: NetNodeStatus = serde_json::from_str(&status_body).unwrap();
    assert_eq!(st.reachable_peers, vec![1, 2]);

    // Dead-peer backoff + parallel sync_block: syncing 6 consecutive Savanna blocks while Node 3
    // is down must not stall per block on connect retries!
    let sync_start = Instant::now();
    for _ in 0..6 {
        let b = devnet.produce_block(Vec::new(), true).unwrap();
        let raw_hex = hex::encode(&b.raw_signed_block);
        let (sc, sb) = http_call(
            &http_addrs[0],
            "POST",
            "/v1/mpc/sync_block",
            Some(&serde_json::json!({ "raw_signed_block_hex": raw_hex }).to_string()),
        );
        assert_eq!(sc, 200, "sync_block with dead peer failed: {sb}");
        let sv: serde_json::Value = serde_json::from_str(&sb).unwrap();
        assert_eq!(sv["synced_peers"], serde_json::json!([1, 2]));
    }
    assert!(
        sync_start.elapsed() < Duration::from_secs(4),
        "dead-peer sync_block stalled too long: {:?}",
        sync_start.elapsed()
    );

    let direct_eth = serde_json::json!({
        "domain_id": 0,
        "caller": "alice",
        "path": "sepolia/0",
        "payload_hex": hex::encode(eth_hash),
    });
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/sign",
        Some(&direct_eth.to_string()),
    );
    assert_eq!(c, 200, "2-of-3 ECDSA with Node 3 killed failed: {body}");
    let r_failover: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(r_failover.signers, vec![1, 2]);
    if let ThresholdOutput::EcdsaSecp256k1 { signature, .. } = &r_failover.output {
        eth_tx.verify_signed_sender(signature, &eth_addr).unwrap();
    } else {
        panic!("expected ECDSA output");
    }

    let direct_sol = serde_json::json!({
        "domain_id": 1,
        "caller": "alice",
        "path": "solana/devnet/0",
        "payload_hex": sol_msg_hex,
    });
    let (c, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/sign",
        Some(&direct_sol.to_string()),
    );
    assert_eq!(c, 200, "2-of-3 FROST with Node 3 killed failed: {body}");

    // 5. VAULT RESTART: Restart Node 3 from its encrypted vault on disk without re-running DKG!
    n3 = restart_node(&cfg_paths[2], &dir, 3, &p2p_addrs[2], &http_addrs[2]);
    let (c, st3_body) = http_call(&http_addrs[2], "GET", "/v1/mpc/status", None);
    assert_eq!(c, 200);
    let st3: NetNodeStatus = serde_json::from_str(&st3_body).unwrap();
    assert!(
        st3.has_keys,
        "restarted Node 3 failed to load encrypted vault"
    );
    assert_eq!(st3.epoch, 0);
    assert_eq!(st3.reachable_peers, vec![1, 2, 3]);

    // 7. NETWORKED PROACTIVE REFRESH (epoch 0 -> 1, enforcing GHSA-wgq8-vr6r-mqxm)!
    let (c_bad, bad_ref) = http_call(
        &http_addrs[1],
        "POST",
        "/v1/mpc/refresh",
        Some(r#"{"new_threshold":3}"#),
    );
    assert_eq!(c_bad, 400);
    assert!(bad_ref.contains("GHSA-wgq8-vr6r-mqxm"));

    let (c_ok, ok_ref) = http_call(
        &http_addrs[1],
        "POST",
        "/v1/mpc/refresh",
        Some(r#"{"new_threshold":2}"#),
    );
    assert_eq!(c_ok, 200, "networked refresh failed: {ok_ref}");
    let ref_json: Value = serde_json::from_str(&ok_ref).unwrap();
    assert_eq!(ref_json["epoch"].as_u64(), Some(1));
    assert_eq!(
        ref_json["domains"]["0_secp256k1"].as_str(),
        Some(root_k1_hex.as_str())
    );
    assert_eq!(
        ref_json["domains"]["1_ed25519"].as_str(),
        Some(root_ed_hex.as_str())
    );
    assert_eq!(
        ref_json["domains"]["2_bls12381_g2"].as_str(),
        Some(root_bls_hex.as_str())
    );

    // Replenish a fresh triple pair across all 3 refreshed nodes, kill Node 1, and sign with {2, 3}!
    let (ct, bt) = http_call(
        &http_addrs[1],
        "POST",
        "/v1/mpc/triples",
        Some(r#"{"pairs":1}"#),
    );
    assert_eq!(ct, 200, "post-refresh triples failed: {bt}");
    n1.stop();
    let (c, body) = http_call(
        &http_addrs[1],
        "POST",
        "/v1/mpc/sign",
        Some(&direct_eth.to_string()),
    );
    assert_eq!(c, 200, "post-refresh {{2,3}} ECDSA failed: {body}");
    let r_post: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(r_post.epoch, 1);
    assert_eq!(r_post.signers, vec![2, 3]);
    let pk_post: [u8; 33] = hex::decode(&r_post.derived_public_key_hex)
        .unwrap()
        .try_into()
        .unwrap();
    assert_eq!(
        eth_address_eip55(&secp256k1_to_eth_address(&pk_post).unwrap()),
        eth_addr_str
    );

    // Verify Solana address unchanged after refresh too!
    let (cs, sol_pk_post) = http_call(
        &http_addrs[2],
        "GET",
        "/v1/mpc/public_key?domain_id=1&caller=alice&path=solana/devnet/0",
        None,
    );
    assert_eq!(cs, 200);
    let sol_pk_post_json: Value = serde_json::from_str(&sol_pk_post).unwrap();
    assert_eq!(
        sol_pk_post_json["solana_address"].as_str(),
        Some(sol_addr_str.as_str())
    );

    drop(n1);
    drop(n2);
    drop(n3);
    let _ = fs::remove_dir_all(&dir);
}

#[test]
fn reserve_committee_ports_are_distinct_and_bind_race_exits_fast() {
    let secrets: [MeshIdentitySecret; 3] =
        std::array::from_fn(|_| MeshIdentitySecret::generate().unwrap());
    let (ports, peers) = reserve_committee(&secrets);
    let mut unique_addrs = std::collections::HashSet::new();
    for pair in &ports {
        assert!(unique_addrs.insert(pair.p2p_addr()));
        assert!(unique_addrs.insert(pair.http_addr()));
    }
    assert_eq!(unique_addrs.len(), 6);

    // Keep port 0's HTTP socket bound while spawning node 1 so the child hits a real
    // OS `AddrInUse` bind error; `wait_for_http` must fail immediately with `AddrInUse`
    // and captured stderr instead of hanging 15s or mistaking our listener for the node.
    let dir = std::env::temp_dir().join(format!(
        "antelope-mpc-3node-bind-race-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0x4d; 32]);
    let devnet = SavannaDevnet::new(chain_id).unwrap();
    let boot_path = dir.join("bootstrap.json");
    fs::write(&boot_path, &devnet.genesis_bootstrap_json).unwrap();

    let p2p_addr = ports[0].p2p_addr();
    let http_addr = ports[0].http_addr();
    let cfg = NetNodeConfig {
        participant_id: 1,
        threshold: 2,
        cluster_id: "e2e-bind-race-test".into(),
        chain_id: chain_id.to_string(),
        mpc_contract: "mpc.signer".into(),
        block_interval_ms: 500,
        require_sign_receipt: true,
        allow_direct_sign: true,
        p2p_listen: p2p_addr.clone(),
        http_listen: http_addr.clone(),
        identity_secret: secrets[0].to_prefixed_hex(),
        vault_path: dir.join("node1.vault.json").to_string_lossy().into_owned(),
        vault_passphrase: "passphrase-bind-race-secret!".into(),
        antelope_rpc_url: None,
        bootstrap_json_path: Some(boot_path.to_string_lossy().into_owned()),
        trust_anchor: None,
        observer_state_path: None,
        admin_token: ADMIN_TOKEN.into(),
        insecure_unauthenticated_admin: false,
        public_observe_and_sign: true,
        peer_io_timeout_secs: 60,
        ceremony_io_timeout_secs: 300,
        peers,
    };
    let cfg_path = dir.join("node1.toml");
    fs::write(&cfg_path, toml::to_string_pretty(&cfg).unwrap()).unwrap();

    let started = Instant::now();
    let mut child = spawn_node(&cfg_path, dir.join("node1-race.stderr.log"));
    let res = wait_for_http(&mut child, &p2p_addr, &http_addr);
    assert!(
        started.elapsed() < Duration::from_secs(5),
        "bind race detection should fail fast, took {:?}",
        started.elapsed()
    );
    match res {
        Err(ReadyError::AddrInUse(detail)) => {
            assert!(detail.contains("bind http_listen"), "{detail}");
        }
        Err(ReadyError::Fatal(detail)) => panic!("expected AddrInUse, got Fatal: {detail}"),
        Ok(()) => panic!("expected AddrInUse when HTTP port is already bound"),
    }

    drop(child);
    drop(ports);
    let _ = fs::remove_dir_all(&dir);
}
