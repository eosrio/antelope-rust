//! End-to-end integration tests for Stage 2:
//! 1. Domain 3 Native Bitcoin Taproot (BIP-340 FROST on `secp256k1` + BIP-341 `TapTweak` +
//!    BIP-350 Bech32m `bc1p...`/`tb1p...`) across `MpcCoordinator`, `MpcHttpServer`
//!    (`/v1/mpc/derive`, `/v1/mpc/observe_and_sign`), `2-of-3 -> 3-of-5` dynamic resharing,
//!    and a live 3-process encrypted `AMPC01` committee + `antelope-mpc derive` CLI.
//! 2. Reference Relayer (`antelope_mpc::relayer` + `antelope-mpc relayer --once` CLI):
//!    full poll -> authenticated `/v1/mpc/sign` -> signed `mpc.signer::respond` push ->
//!    cryptographic verification of both relayer tx sig and threshold sig -> idempotent cursor
//!    & restart durability -> transient 502/503 retry backoff -> 401 auth fail-closed ->
//!    Prometheus `/metrics` -> optional target-chain RPC broadcaster hook.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use antelope_crypto::{
    CanonicalCheckMode, MeshIdentitySecret, PrivateKey, base58_decode, recover_k1,
    verify_schnorr_bip340,
};
use antelope_mpc::cross_chain::{decode_taproot_address, taproot_script_pubkey};
use antelope_mpc::devnet::SavannaDevnet;
use antelope_mpc::frost_bip340::TaprootTweakMode;
use antelope_mpc::net_node::{ADMIN_TOKEN_ENV, NetNodeConfig, PeerEntry};
use antelope_mpc::observer::{ObserverConfig, SavannaMpcObserver, SignActionPayload};
use antelope_mpc::relayer::{
    MpcRelayer, PendingContractRequest, RelayerConfig, RelayerError, RespondActionPayload,
    TargetChainBroadcastConfig,
};
use antelope_mpc::service::{
    DOMAIN_ECDSA_SECP256K1, DOMAIN_TAPROOT_BIP340, MpcCoordinator, MpcHttpServer, SignedResponse,
    ThresholdOutput,
};
use antelope_primitives::{Checksum256, FcDecode, Name, Transaction, WirePublicKey};
use serde_json::Value;

const ADMIN_TOKEN: &str = "stage2-taproot-relayer-bearer-token-0123456789abcdef";

fn bin_path() -> &'static str {
    env!("CARGO_BIN_EXE_antelope-mpc")
}

fn free_loopback_port() -> u16 {
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
}

struct ChildGuard(Option<Child>);

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Some(mut child) = self.0.take() {
            let _ = child.kill();
            let _ = child.wait();
        }
    }
}

fn spawn_node(config_path: &std::path::Path) -> ChildGuard {
    let child = Command::new(bin_path())
        .args(["node", "--config", &config_path.to_string_lossy()])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("spawn antelope-mpc node");
    ChildGuard(Some(child))
}

fn http_call(
    addr: &str,
    method: &str,
    path: &str,
    body: Option<&str>,
    auth: Option<&str>,
) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect http");
    stream.set_read_timeout(Some(Duration::from_secs(30))).ok();
    stream.set_write_timeout(Some(Duration::from_secs(10))).ok();
    let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\n");
    if let Some(tok) = auth {
        req.push_str(&format!("Authorization: Bearer {tok}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!(
            "Content-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{b}",
            b.len()
        ));
    } else {
        req.push_str("Connection: close\r\n\r\n");
    }
    stream.write_all(req.as_bytes()).unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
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

fn wait_for_http(addr: &str) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect(addr).is_ok() {
            let (code, _) = http_call(addr, "GET", "/v1/mpc/status", None, None);
            if code == 200 {
                return;
            }
        }
        thread::sleep(Duration::from_millis(50));
    }
    panic!("node at {addr} did not become ready within 15s");
}

// ===============================================================================================
// 1. Domain 3 Taproot BIP-340 FROST: HTTP /derive, Savanna observe_and_sign, 2-of-3 -> 3-of-5
// ===============================================================================================

#[test]
fn taproot_bip340_http_derive_2of3_and_3of5_reshare_and_observer_e2e() {
    let chain_id = Checksum256([0x61; 32]);
    let caller = Name::from_str("alice").unwrap();
    let mut devnet = SavannaDevnet::new(chain_id).unwrap();
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 1).unwrap();
    let obs = SavannaMpcObserver::from_bootstrap_json(
        ObserverConfig::default_for_chain(chain_id),
        &devnet.genesis_bootstrap_json,
    )
    .unwrap();
    coord.attach_observer(obs).unwrap();

    // Finalize a Domain 3 Taproot signing request in Savanna block #101.
    let sighash = Checksum256([0x7b; 32]);
    let sign_payload = SignActionPayload {
        caller,
        domain_id: DOMAIN_TAPROOT_BIP340,
        path: "btc/vault/0".into(),
        payload_hash: sighash,
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let b101 = devnet
        .produce_block(
            vec![(
                SavannaDevnet::build_sign_action(&sign_payload).unwrap(),
                Vec::new(),
            )],
            false,
        )
        .unwrap();
    let b102 = devnet.produce_block(Vec::new(), true).unwrap();
    let b103 = devnet.produce_block(Vec::new(), true).unwrap();
    for raw in [
        &b101.raw_signed_block,
        &b102.raw_signed_block,
        &b103.raw_signed_block,
    ] {
        coord
            .observer_mut()
            .unwrap()
            .apply_signed_block_bytes(raw)
            .unwrap();
    }
    let env = devnet.build_sign_proof_envelope(101, 0).unwrap();

    let shared = Arc::new(Mutex::new(coord));
    let mut server = MpcHttpServer::start("127.0.0.1:0", Arc::clone(&shared)).unwrap();
    let addr = server.local_addr().to_string();

    // GET /v1/mpc/derive works as an alias for /v1/mpc/public_key and isolates Domain 3 from Domain 0!
    let (c0, b0) = http_call(
        &addr,
        "GET",
        "/v1/mpc/derive?domain_id=0&caller=alice&path=btc%2Fvault%2F0",
        None,
        None,
    );
    assert_eq!(c0, 200);
    let pk0: Value = serde_json::from_str(&b0).unwrap();

    let (c3, b3) = http_call(
        &addr,
        "GET",
        "/v1/mpc/derive?domain_id=3&caller=alice&path=btc%2Fvault%2F0",
        None,
        None,
    );
    assert_eq!(c3, 200, "derive domain 3 failed: {b3}");
    let pk3: Value = serde_json::from_str(&b3).unwrap();
    assert_ne!(
        pk0["derivation_digest_hex"], pk3["derivation_digest_hex"],
        "Domain 3 Taproot tweak must be strictly domain-isolated from Domain 0 ECDSA tweak"
    );
    let orig_output_hex = pk3["derived_public_key_hex"].as_str().unwrap().to_owned();
    let orig_output_xonly: [u8; 32] = hex::decode(&orig_output_hex).unwrap().try_into().unwrap();
    let orig_mainnet = pk3["taproot_address_mainnet"].as_str().unwrap().to_owned();
    let orig_testnet = pk3["taproot_address_testnet"].as_str().unwrap().to_owned();
    assert_eq!(
        decode_taproot_address(&orig_mainnet).unwrap(),
        ("bc".to_owned(), orig_output_xonly)
    );
    assert_eq!(
        decode_taproot_address(&orig_testnet).unwrap(),
        ("tb".to_owned(), orig_output_xonly)
    );
    assert_eq!(
        pk3["taproot_script_pubkey_hex"].as_str().unwrap(),
        hex::encode(taproot_script_pubkey(&orig_output_xonly))
    );

    // POST /v1/mpc/observe_and_sign signs the finalized Savanna Domain 3 Taproot request!
    let (c_obs, b_obs) = http_call(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&serde_json::to_string(&env).unwrap()),
        None,
    );
    assert_eq!(c_obs, 200, "observe_and_sign domain 3 failed: {b_obs}");
    let obs_resp: SignedResponse = serde_json::from_str(&b_obs).unwrap();
    assert_eq!(obs_resp.domain_id, DOMAIN_TAPROOT_BIP340);
    let ThresholdOutput::TaprootBip340 {
        signature,
        output_public_key_hex,
        taproot_address_mainnet,
        ..
    } = &obs_resp.output
    else {
        panic!("expected TaprootBip340 output");
    };
    assert_eq!(output_public_key_hex, &orig_output_hex);
    assert_eq!(taproot_address_mainnet, &orig_mainnet);
    assert_eq!(
        verify_schnorr_bip340(&orig_output_xonly, sighash.as_bytes(), &signature.bytes),
        Ok(true)
    );

    // Reshare 2-of-3 -> 3-of-5 via HTTP /v1/mpc/reshare: bc1p/tb1p address stays bit-for-bit identical!
    let (c_rs, b_rs) = http_call(
        &addr,
        "POST",
        "/v1/mpc/reshare",
        Some(
            r#"{"expected_epoch":0,"new_threshold":3,"new_participants":[1,2,3,4,5],"confirm":true}"#,
        ),
        None,
    );
    assert_eq!(c_rs, 200, "reshare failed: {b_rs}");

    let (c3_after, b3_after) = http_call(
        &addr,
        "GET",
        "/v1/mpc/derive?domain_id=3&caller=alice&path=btc%2Fvault%2F0",
        None,
        None,
    );
    assert_eq!(c3_after, 200);
    let pk3_after: Value = serde_json::from_str(&b3_after).unwrap();
    assert_eq!(pk3_after["taproot_address_mainnet"], orig_mainnet);
    assert_eq!(pk3_after["taproot_address_testnet"], orig_testnet);
    assert_eq!(pk3_after["derived_public_key_hex"], orig_output_hex);

    // Every 3-of-5 subset (including brand-new operators 4 & 5) produces a valid BIP-340 signature
    // for the EXACT same bc1p... output key!
    {
        let mut g = shared.lock().unwrap();
        let msg = [0xe4u8; 32];
        for subset in [&[1u16, 4, 5][..], &[2, 4, 5][..], &[3, 4, 5][..]] {
            let (sig, resp) = g
                .sign_taproot_bip340(
                    subset,
                    caller,
                    "btc/vault/0",
                    &msg,
                    TaprootTweakMode::KeyPathOnly,
                    None,
                )
                .unwrap();
            assert_eq!(resp.epoch, 1);
            assert_eq!(resp.derived_public_key_hex, orig_output_hex);
            assert_eq!(
                verify_schnorr_bip340(&orig_output_xonly, &msg, &sig.bytes),
                Ok(true)
            );
        }
    }

    server.shutdown();
}

// ===============================================================================================
// 2. Live 3-Process Networked Taproot BIP-340 FROST + Failover + `antelope-mpc derive` CLI
// ===============================================================================================

#[test]
fn three_process_networked_taproot_bip340_derive_sign_and_cli_e2e() {
    let dir = std::env::temp_dir().join(format!(
        "antelope-mpc-3node-taproot-e2e-{}",
        std::process::id()
    ));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0x74; 32]);
    let mut secrets = Vec::new();
    let mut p2p_addrs = Vec::new();
    let mut http_addrs = Vec::new();
    let mut peers = Vec::new();
    for id in 1u16..=3 {
        let sk = MeshIdentitySecret::generate().unwrap();
        let p2p = format!("127.0.0.1:{}", free_loopback_port());
        let http = format!("127.0.0.1:{}", free_loopback_port());
        peers.push(PeerEntry {
            participant_id: id,
            addr: p2p.clone(),
            public_key: sk.public_key().to_prefixed_hex(),
        });
        secrets.push(sk);
        p2p_addrs.push(p2p);
        http_addrs.push(http);
    }

    let mut cfg_paths = Vec::new();
    for idx in 0..3 {
        let id = (idx + 1) as u16;
        let vault = dir.join(format!("node{id}.vault.json"));
        let cfg = NetNodeConfig {
            participant_id: id,
            threshold: 2,
            cluster_id: "taproot-3node-e2e".into(),
            chain_id: chain_id.to_string(),
            mpc_contract: "mpc.signer".into(),
            block_interval_ms: 200,
            require_sign_receipt: false,
            allow_direct_sign: true,
            p2p_listen: p2p_addrs[idx].clone(),
            http_listen: http_addrs[idx].clone(),
            identity_secret: secrets[idx].to_prefixed_hex(),
            vault_path: vault.to_string_lossy().into_owned(),
            vault_passphrase: format!("taproot-pass-{id}!"),
            antelope_rpc_url: None,
            bootstrap_json_path: None,
            trust_anchor: None,
            observer_state_path: None,
            admin_token: ADMIN_TOKEN.into(),
            insecure_unauthenticated_admin: false,
            public_observe_and_sign: false,
            peer_io_timeout_secs: 60,
            ceremony_io_timeout_secs: 300,
            peers: peers.clone(),
        };
        let cp = dir.join(format!("node{id}.toml"));
        fs::write(&cp, toml::to_string_pretty(&cfg).unwrap()).unwrap();
        cfg_paths.push(cp);
    }

    let mut n1 = spawn_node(&cfg_paths[0]);
    let n2 = spawn_node(&cfg_paths[1]);
    let n3 = spawn_node(&cfg_paths[2]);
    for addr in &http_addrs {
        wait_for_http(addr);
    }

    let (code, body) = http_call(
        &http_addrs[0],
        "POST",
        "/v1/mpc/dkg",
        Some("{}"),
        Some(ADMIN_TOKEN),
    );
    assert_eq!(code, 200, "DKG failed: {body}");

    // Exercise the `antelope-mpc derive` CLI subcommand against live Node 2!
    let cli_out = Command::new(bin_path())
        .args([
            "derive",
            "--node-url",
            &format!("http://{}", http_addrs[1]),
            "--domain-id",
            "3",
            "--caller",
            "alice",
            "--path",
            "btc/0",
        ])
        .output()
        .expect("run antelope-mpc derive");
    assert!(
        cli_out.status.success(),
        "derive CLI failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let derived_json: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    let out_xonly_hex = derived_json["derived_public_key_hex"]
        .as_str()
        .unwrap()
        .to_owned();
    let out_xonly: [u8; 32] = hex::decode(&out_xonly_hex).unwrap().try_into().unwrap();
    let bc1p = derived_json["taproot_address_mainnet"]
        .as_str()
        .unwrap()
        .to_owned();
    let tb1p = derived_json["taproot_address_testnet"]
        .as_str()
        .unwrap()
        .to_owned();
    assert!(bc1p.starts_with("bc1p") && tb1p.starts_with("tb1p"));
    assert_eq!(
        decode_taproot_address(&bc1p).unwrap(),
        ("bc".to_owned(), out_xonly)
    );

    // Kill Node 1 to prove 2-of-3 failover signing over live AMPC01 TCP with {2, 3}!
    if let Some(mut c1) = n1.0.take() {
        let _ = c1.kill();
        let _ = c1.wait();
    }

    // Sign in all 3 TaprootTweakMode variants (KeyPathOnly, ScriptTree, Untweaked).
    let sighash = [0x3du8; 32];
    let merkle_root = [0x99u8; 32];
    let modes = [
        serde_json::json!({
            "domain_id": 3,
            "caller": "alice",
            "path": "btc/0",
            "payload_hex": hex::encode(sighash),
        }),
        serde_json::json!({
            "domain_id": 3,
            "caller": "alice",
            "path": "btc/0",
            "payload_hex": hex::encode(sighash),
            "taproot_merkle_root_hex": hex::encode(merkle_root),
        }),
        serde_json::json!({
            "domain_id": 3,
            "caller": "alice",
            "path": "btc/0",
            "payload_hex": hex::encode(sighash),
            "taproot_untweaked": true,
        }),
    ];

    for (idx, req) in modes.iter().enumerate() {
        let (c, resp_body) = http_call(
            &http_addrs[1],
            "POST",
            "/v1/mpc/sign",
            Some(&req.to_string()),
            Some(ADMIN_TOKEN),
        );
        assert_eq!(c, 200, "Taproot mode {idx} sign failed: {resp_body}");
        let signed: SignedResponse = serde_json::from_str(&resp_body).unwrap();
        assert_eq!(signed.domain_id, DOMAIN_TAPROOT_BIP340);
        assert_eq!(signed.signers, vec![2, 3]);
        let ThresholdOutput::TaprootBip340 {
            signature,
            output_public_key_hex,
            taproot_address_mainnet,
            ..
        } = &signed.output
        else {
            panic!("expected TaprootBip340 output");
        };
        if idx == 0 {
            assert_eq!(output_public_key_hex, &out_xonly_hex);
            assert_eq!(taproot_address_mainnet, &bc1p);
        }
        let pk_x: [u8; 32] = hex::decode(output_public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            verify_schnorr_bip340(&pk_x, &sighash, &signature.bytes),
            Ok(true),
            "independent BIP-340 verify failed for mode {idx}"
        );
    }

    drop(n1);
    drop(n2);
    drop(n3);
    let _ = fs::remove_dir_all(&dir);
}

// ===============================================================================================
// 3. Reference Relayer Full Lifecycle Loopback E2E Test
// ===============================================================================================

struct MockAntelopeState {
    chain_id: Checksum256,
    relayer_expected_pk: [u8; 33],
    lib_num: u32,
    head_num: u32,
    rows: Vec<PendingContractRequest>,
    pushed_responds: Vec<RespondActionPayload>,
    fail_push_once: AtomicBool,
}

type ParsedHttpReq = (String, String, BTreeMap<String, String>, Vec<u8>);

fn read_http_req(stream: &mut TcpStream) -> Option<ParsedHttpReq> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let sep = loop {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };
    let head = std::str::from_utf8(&buf[..sep]).ok()?;
    let mut lines = head.lines();
    let req_line = lines.next()?;
    let mut parts = req_line.split_whitespace();
    let method = parts.next()?.to_owned();
    let path = parts.next()?.to_owned();
    let mut headers = BTreeMap::new();
    let mut content_len = 0usize;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vv = v.trim().to_owned();
            if kl == "content-length" {
                content_len = vv.parse().unwrap_or(0);
            }
            headers.insert(kl, vv);
        }
    }
    let mut body = buf[sep + 4..].to_vec();
    while body.len() < content_len {
        let n = stream.read(&mut chunk).ok()?;
        if n == 0 {
            break;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    body.truncate(content_len);
    Some((method, path, headers, body))
}

fn write_http(stream: &mut TcpStream, status: &str, body: &str) {
    let resp = format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let _ = stream.write_all(resp.as_bytes());
}

fn spawn_mock_antelope(state: Arc<Mutex<MockAntelopeState>>) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_f = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_f.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some((_method, path, _headers, body)) = read_http_req(&mut s) else {
                        continue;
                    };
                    let mut st = state.lock().unwrap();
                    match path.as_str() {
                        "/v1/chain/get_info" => {
                            let mut head_id = [0u8; 32];
                            head_id[0..4].copy_from_slice(&st.head_num.to_be_bytes());
                            head_id[8..12].copy_from_slice(&0xdead_beefu32.to_le_bytes());
                            let mut lib_id = [0u8; 32];
                            lib_id[0..4].copy_from_slice(&st.lib_num.to_be_bytes());
                            lib_id[8..12].copy_from_slice(&0xcafe_babeu32.to_le_bytes());
                            let info = serde_json::json!({
                                "chain_id": st.chain_id.to_string(),
                                "head_block_num": st.head_num,
                                "head_block_id": Checksum256(head_id).to_string(),
                                "head_block_time": "2026-12-09T20:45:00.000",
                                "last_irreversible_block_num": st.lib_num,
                                "last_irreversible_block_id": Checksum256(lib_id).to_string(),
                            });
                            write_http(&mut s, "200 OK", &info.to_string());
                        }
                        "/v1/chain/get_table_rows" => {
                            let req: Value = serde_json::from_slice(&body).unwrap_or(Value::Null);
                            let lb: u64 = req["lower_bound"]
                                .as_str()
                                .and_then(|v| v.parse().ok())
                                .unwrap_or(0);
                            let rows: Vec<_> = st
                                .rows
                                .iter()
                                .filter(|r| r.request_id >= lb)
                                .cloned()
                                .collect();
                            let out = serde_json::json!({
                                "rows": rows,
                                "more": false,
                                "next_key": "",
                            });
                            write_http(&mut s, "200 OK", &out.to_string());
                        }
                        "/v1/chain/push_transaction" => {
                            // Inject one transient 503 to verify exponential backoff retry!
                            if st.fail_push_once.swap(false, Ordering::SeqCst) {
                                write_http(
                                    &mut s,
                                    "503 Service Unavailable",
                                    r#"{"error":"transient node busy"}"#,
                                );
                                continue;
                            }
                            let req: Value = serde_json::from_slice(&body).unwrap();
                            let sig_str = req["signatures"][0].as_str().unwrap();
                            let raw_sig = base58_decode(sig_str.strip_prefix("SIG_K1_").unwrap())
                                .expect("valid SIG_K1_ base58");
                            let sig65: [u8; 65] = raw_sig[..65].try_into().unwrap();
                            let packed_trx =
                                hex::decode(req["packed_trx"].as_str().unwrap()).unwrap();
                            let trx = Transaction::from_fc_bytes(&packed_trx).unwrap();
                            let digest = trx.sig_digest(&st.chain_id, &[]).unwrap();
                            let rec_pk =
                                recover_k1(&digest, &sig65, CanonicalCheckMode::EnforceCanonical)
                                    .expect("relayer tx signature must be canonical and valid");
                            assert_eq!(rec_pk, st.relayer_expected_pk);
                            assert_eq!(trx.actions.len(), 1);
                            assert_eq!(trx.actions[0].account.to_string(), "mpc.signer");
                            assert_eq!(trx.actions[0].name.to_string(), "respond");
                            let respond =
                                RespondActionPayload::from_fc_bytes(&trx.actions[0].data).unwrap();
                            // Mark row fulfilled on-chain!
                            if let Some(row) = st
                                .rows
                                .iter_mut()
                                .find(|r| r.request_id == respond.request_id)
                            {
                                row.status = 1;
                            }
                            let tx_id = trx.id().unwrap().to_string();
                            st.pushed_responds.push(respond);
                            write_http(
                                &mut s,
                                "202 Accepted",
                                &serde_json::json!({ "transaction_id": tx_id }).to_string(),
                            );
                        }
                        _ => write_http(&mut s, "404 Not Found", r#"{"error":"unknown"}"#),
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), stop)
}

fn spawn_mock_mpc(
    coord: Arc<Mutex<MpcCoordinator>>,
    expected_token: String,
    fail_sign_once: Arc<AtomicBool>,
) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_f = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_f.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some((_method, path, headers, body)) = read_http_req(&mut s) else {
                        continue;
                    };
                    if path != "/v1/mpc/sign" {
                        write_http(&mut s, "404 Not Found", r#"{"error":"unknown"}"#);
                        continue;
                    }
                    let want = format!("Bearer {expected_token}");
                    if headers.get("authorization").map(String::as_str) != Some(want.as_str()) {
                        write_http(
                            &mut s,
                            "401 Unauthorized",
                            r#"{"error":"invalid admin bearer token"}"#,
                        );
                        continue;
                    }
                    // Inject one transient 502 error to prove MPC signing retries with backoff!
                    if fail_sign_once.swap(false, Ordering::SeqCst) {
                        write_http(
                            &mut s,
                            "502 Bad Gateway",
                            r#"{"error":"transient mpc peer"}"#,
                        );
                        continue;
                    }
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    let domain_id = req["domain_id"].as_u64().unwrap();
                    let caller = Name::from_str(req["caller"].as_str().unwrap()).unwrap();
                    let p = req["path"].as_str().unwrap();
                    let payload = hex::decode(req["payload_hex"].as_str().unwrap()).unwrap();
                    let mut g = coord.lock().unwrap();
                    let signers = g.default_signers();
                    let signed = match domain_id {
                        DOMAIN_ECDSA_SECP256K1 => {
                            let h: [u8; 32] = payload.try_into().unwrap();
                            g.sign_ecdsa(&signers, caller, p, &h, None).unwrap().1
                        }
                        DOMAIN_TAPROOT_BIP340 => {
                            g.sign_taproot_bip340(
                                &signers,
                                caller,
                                p,
                                &payload,
                                TaprootTweakMode::KeyPathOnly,
                                None,
                            )
                            .unwrap()
                            .1
                        }
                        other => {
                            write_http(
                                &mut s,
                                "400 Bad Request",
                                &format!(r#"{{"error":"unsupported domain {other}"}}"#),
                            );
                            continue;
                        }
                    };
                    write_http(&mut s, "200 OK", &serde_json::to_string(&signed).unwrap());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), stop)
}

fn spawn_mock_evm_rpc(received: Arc<Mutex<Vec<String>>>) -> (String, Arc<AtomicBool>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    listener.set_nonblocking(true).unwrap();
    let stop = Arc::new(AtomicBool::new(false));
    let stop_f = Arc::clone(&stop);
    thread::spawn(move || {
        while !stop_f.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
                    let Some((_method, _path, _headers, body)) = read_http_req(&mut s) else {
                        continue;
                    };
                    let req: Value = serde_json::from_slice(&body).unwrap();
                    assert_eq!(req["method"], "eth_sendRawTransaction");
                    let raw_tx = req["params"][0].as_str().unwrap().to_owned();
                    received.lock().unwrap().push(raw_tx);
                    let resp = serde_json::json!({
                        "jsonrpc": "2.0",
                        "id": req["id"],
                        "result": "0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
                    });
                    write_http(&mut s, "200 OK", &resp.to_string());
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(10));
                }
                Err(_) => break,
            }
        }
    });
    (format!("http://{addr}"), stop)
}

#[test]
fn reference_relayer_full_lifecycle_idempotency_retry_auth_and_broadcast_e2e() {
    let dir = std::env::temp_dir().join(format!("antelope-mpc-relayer-e2e-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();

    let chain_id = Checksum256([0x91; 32]);
    let coord = Arc::new(Mutex::new(
        MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 4).unwrap(),
    ));

    // Dedicated relayer signing key generated cleanly in-test (never hardcoded in production).
    let relayer_key = PrivateKey::from_k1_bytes([0x47; 32]).unwrap();
    let WirePublicKey::K1(relayer_pk) = relayer_key.public_key() else {
        panic!("expected K1 pubkey");
    };
    let key_file = dir.join("relayer.key");
    fs::write(&key_file, relayer_key.to_pvt_string()).unwrap();

    let digest_ecdsa = [0x1au8; 32];
    let digest_taproot = [0x2bu8; 32];
    let digest_unfinalized = [0x3cu8; 32];

    let ant_state = Arc::new(Mutex::new(MockAntelopeState {
        chain_id,
        relayer_expected_pk: relayer_pk,
        lib_num: 100,
        head_num: 105,
        rows: vec![
            PendingContractRequest {
                request_id: 1,
                caller: "alice".into(),
                domain_id: DOMAIN_ECDSA_SECP256K1,
                path: "evm/0".into(),
                payload_hash: hex::encode(digest_ecdsa),
                tweak: String::new(),
                callback_contract: String::new(),
                callback_action: String::new(),
                status: 0,
                created_block: 98, // <= LIB 100 -> eligible immediately
                action_index: None,
                raw_foreign_tx_hex: Some("02f86b01".into()),
            },
            PendingContractRequest {
                request_id: 2,
                caller: "bob".into(),
                domain_id: DOMAIN_TAPROOT_BIP340,
                path: "btc/0".into(),
                payload_hash: hex::encode(digest_taproot),
                tweak: String::new(),
                callback_contract: String::new(),
                callback_action: String::new(),
                status: 0,
                created_block: 100, // == LIB 100 -> eligible immediately
                action_index: None,
                raw_foreign_tx_hex: None,
            },
            PendingContractRequest {
                request_id: 3,
                caller: "carol".into(),
                domain_id: DOMAIN_TAPROOT_BIP340,
                path: "btc/1".into(),
                payload_hash: hex::encode(digest_unfinalized),
                tweak: String::new(),
                callback_contract: String::new(),
                callback_action: String::new(),
                status: 0,
                created_block: 104, // > LIB 100 -> must be deferred until LIB >= 104!
                action_index: None,
                raw_foreign_tx_hex: None,
            },
        ],
        pushed_responds: Vec::new(),
        fail_push_once: AtomicBool::new(true),
    }));

    let fail_sign_once = Arc::new(AtomicBool::new(true));
    let evm_received = Arc::new(Mutex::new(Vec::new()));
    let (ant_url, stop_ant) = spawn_mock_antelope(Arc::clone(&ant_state));
    let (mpc_url, stop_mpc) = spawn_mock_mpc(
        Arc::clone(&coord),
        ADMIN_TOKEN.into(),
        Arc::clone(&fail_sign_once),
    );
    let (evm_url, stop_evm) = spawn_mock_evm_rpc(Arc::clone(&evm_received));

    let state_file = dir.join("relayer.state.json");
    let base_cfg = RelayerConfig {
        antelope_rpc_url: ant_url.clone(),
        mpc_node_url: mpc_url.clone(),
        mpc_contract: "mpc.signer".into(),
        chain_id: Some(chain_id.to_string()),
        responder: "relayer.mpc".into(),
        responder_permission: "active".into(),
        relayer_key_file: Some(key_file.to_string_lossy().into_owned()),
        relayer_key_env: "ANTELOPE_MPC_RELAYER_KEY".into(),
        mpc_admin_token_file: None,
        mpc_admin_token_env: ADMIN_TOKEN_ENV.into(),
        state_path: Some(state_file.to_string_lossy().into_owned()),
        poll_interval_ms: 100,
        table_batch_limit: 50,
        require_irreversible: true,
        use_action_proofs: false,
        eosio_canonical: false,
        tx_expiration_secs: 60,
        max_retries: 3,
        initial_backoff_ms: 10,
        max_backoff_ms: 50,
        mpc_http_timeout_secs: antelope_mpc::relayer::DEFAULT_MPC_HTTP_TIMEOUT_SECS,
        leader_failover_delay_secs: antelope_mpc::relayer::DEFAULT_LEADER_FAILOVER_DELAY_SECS,
        metrics_listen: Some("127.0.0.1:0".into()),
        offchain_only_domains: Vec::new(),
        target_chain: TargetChainBroadcastConfig {
            evm_rpc_url: Some(evm_url),
            solana_rpc_url: None,
            bitcoin_rpc_url: None,
            webhook_url: None,
        },
    };

    // 1. Auth failure fail-closed: wrong bearer token MUST fail closed with AuthFailed (401),
    //    push zero respond transactions, and leave persisted state completely untouched!
    {
        let mut bad_cfg = base_cfg.clone();
        bad_cfg.metrics_listen = None;
        let mut bad_relayer =
            MpcRelayer::new(bad_cfg, relayer_key.clone(), "wrong-token-0000".into()).unwrap();
        let err = bad_relayer.poll_once().unwrap_err();
        assert!(
            matches!(err, RelayerError::AuthFailed { status: 401, .. }),
            "expected AuthFailed 401, got {err:?}"
        );
        assert_eq!(
            bad_relayer
                .metrics()
                .mpc_auth_err_total
                .load(Ordering::Relaxed),
            1
        );
        assert!(ant_state.lock().unwrap().pushed_responds.is_empty());
        assert!(bad_relayer.state().submitted_request_ids.is_empty());
    }

    // 2. Full authenticated poll cycle: retries past injected 502 (MPC) and 503 (push_transaction),
    //    relays finalized requests #1 (ECDSA) & #2 (Taproot BIP-340), defers unfinalized #3,
    //    forwards EVM raw tx via target broadcaster, and serves Prometheus /metrics!
    let mut relayer =
        MpcRelayer::new(base_cfg.clone(), relayer_key.clone(), ADMIN_TOKEN.into()).unwrap();
    let r1 = relayer.poll_once().unwrap();
    assert_eq!(r1.relayed_request_ids, vec![1, 2]);
    assert_eq!(r1.skipped_unfinalized, 1);
    assert_eq!(r1.skipped_dedup, 0);
    assert!(r1.errors.is_empty());
    assert_eq!(
        r1.target_broadcasts.get(&1).map(String::as_str),
        Some("0xaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa")
    );
    assert_eq!(evm_received.lock().unwrap().as_slice(), &["0x02f86b01"]);
    assert!(
        relayer.metrics().retries_total.load(Ordering::Relaxed) >= 2,
        "expected retries for both injected 502 and 503 faults"
    );

    // Cryptographically verify BOTH threshold signatures that landed inside mpc.signer::respond!
    {
        let st = ant_state.lock().unwrap();
        assert_eq!(st.pushed_responds.len(), 2);
        // Request 1 (Domain 0 ECDSA)
        let resp1 = &st.pushed_responds[0];
        assert_eq!(resp1.request_id, 1);
        let pk1: [u8; 33] = resp1.derived_pubkey.as_slice().try_into().unwrap();
        let sig1: [u8; 65] = resp1.signature.as_slice().try_into().unwrap();
        assert_eq!(
            recover_k1(
                &Checksum256(digest_ecdsa),
                &sig1,
                CanonicalCheckMode::AllowNonCanonicalK1
            )
            .unwrap(),
            pk1
        );
        // Request 2 (Domain 3 Taproot BIP-340)
        let resp2 = &st.pushed_responds[1];
        assert_eq!(resp2.request_id, 2);
        assert_eq!(resp2.derived_pubkey.len(), 32);
        assert_eq!(resp2.signature.len(), 64);
        assert_eq!(
            verify_schnorr_bip340(&resp2.derived_pubkey, &digest_taproot, &resp2.signature),
            Ok(true)
        );
    }

    // Verify Prometheus /metrics and /healthz HTTP endpoints!
    let metrics_addr = relayer.metrics_addr().unwrap().to_string();
    let (mc, mbody) = http_call(&metrics_addr, "GET", "/metrics", None, None);
    assert_eq!(mc, 200);
    assert!(mbody.contains("antelope_mpc_relayer_respond_push_ok_total 2"));
    assert!(mbody.contains("antelope_mpc_relayer_target_broadcast_ok_total 1"));
    let (hc, hbody) = http_call(&metrics_addr, "GET", "/healthz", None, None);
    assert_eq!(hc, 200);
    assert!(hbody.contains("true"));
    drop(relayer);

    // 3. Idempotent restart check: even if request #1 were still shown pending on a lagging RPC,
    //    a freshly restarted relayer loading `relayer.state.json` skips it with zero duplicate push!
    {
        let mut st = ant_state.lock().unwrap();
        st.rows[0].status = 0; // simulate lagging RPC returning row 1 still pending
    }
    let mut cfg_restart = base_cfg.clone();
    cfg_restart.metrics_listen = None;
    let mut restarted = MpcRelayer::new(cfg_restart, relayer_key, ADMIN_TOKEN.into()).unwrap();
    let r2 = restarted.poll_once().unwrap();
    assert!(r2.relayed_request_ids.is_empty());
    assert_eq!(r2.skipped_unfinalized, 1);
    assert_eq!(ant_state.lock().unwrap().pushed_responds.len(), 2);
    drop(restarted);

    // 4. Advance LIB -> 105 and invoke the real `antelope-mpc relayer --config ... --once` CLI
    //    (loading key from key file and bearer token from env var)!
    ant_state.lock().unwrap().lib_num = 105;
    let mut cli_cfg = base_cfg;
    cli_cfg.metrics_listen = None;
    let cfg_path = dir.join("relayer.toml");
    fs::write(&cfg_path, toml::to_string_pretty(&cli_cfg).unwrap()).unwrap();

    let cli_out = Command::new(bin_path())
        .args(["relayer", "--config", &cfg_path.to_string_lossy(), "--once"])
        .env(ADMIN_TOKEN_ENV, ADMIN_TOKEN)
        .output()
        .expect("run antelope-mpc relayer --once");
    assert!(
        cli_out.status.success(),
        "relayer CLI failed: {}",
        String::from_utf8_lossy(&cli_out.stderr)
    );
    let cli_report: Value = serde_json::from_slice(&cli_out.stdout).unwrap();
    assert_eq!(cli_report["relayed_request_ids"], serde_json::json!([3]));
    assert_eq!(ant_state.lock().unwrap().pushed_responds.len(), 3);
    let resp3 = &ant_state.lock().unwrap().pushed_responds[2];
    assert_eq!(resp3.request_id, 3);
    assert_eq!(
        verify_schnorr_bip340(&resp3.derived_pubkey, &digest_unfinalized, &resp3.signature),
        Ok(true)
    );

    stop_ant.store(true, Ordering::Relaxed);
    stop_mpc.store(true, Ordering::Relaxed);
    stop_evm.store(true, Ordering::Relaxed);
    let _ = fs::remove_dir_all(&dir);
}
