//! End-to-end tests for `antelope-mpc`:
//! - Full 3-node (`2-of-3`) and dishonest-majority (`3-of-3`) Pedersen DKG & threshold signing
//!   across Domain 0 (presignature-free 3-round secp256k1 ECDSA), Domain 1 (RFC 9591 FROST
//!   Ed25519), and Domain 2 (1-round BLS12-381 publicly verifiable CKD).
//! - Direct signature verification against `k256`, `antelope-crypto` (`recover_k1`, `verify_k1`,
//!   `verify_ed25519`), `ed25519-dalek`, and `bls12_381` (`BLS_PRIMITIVES2` pairing equation).
//! - Proactive key share refresh preserving group public keys across epochs + `GHSA-wgq8-vr6r-mqxm`
//!   threshold-change rejection.
//! - End-to-end `SavannaActionProof` light-client observation with real BLS12-381 Strong QCs,
//!   unfinalized proof rejection, every adversarial tamper rejection, and live HTTP+JSON service.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use antelope_crypto::{CanonicalCheckMode, recover_k1, verify_ed25519, verify_k1};
use antelope_mpc::ckd_bls::{CkdEphemeralKeypair, g1_to_spring_le, g2_to_spring_le};
use antelope_mpc::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use antelope_mpc::devnet::SavannaDevnet;
use antelope_mpc::dkg::proactive_refresh;
use antelope_mpc::error::MpcError;
use antelope_mpc::kdf::{
    derive_app_id, derive_ed25519_child_pk, derive_secp256k1_child_pk, derive_tweak,
    secp256k1_tweak_scalar,
};
use antelope_mpc::observer::{ObserverConfig, SavannaMpcObserver, SignActionPayload};
use antelope_mpc::service::{
    CoordinatorStatus, DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DOMAIN_FROST_ED25519,
    DerivedPublicKeyResponse, MpcCoordinator, MpcHttpServer, SignedResponse, ThresholdOutput,
};
use antelope_primitives::{Checksum256, Name};
use k256::elliptic_curve::point::AffineCoordinates;
use sha3::{Digest, Sha3_256};

fn http_request(addr: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback mpc server");
    let payload = body.unwrap_or("");
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
    stream.write_all(req.as_bytes()).expect("write http req");
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).expect("read http resp");
    let text = String::from_utf8(raw).expect("utf8 resp");
    let (head, resp_body) = text.split_once("\r\n\r\n").expect("http separator");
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

#[test]
fn three_node_2of3_all_three_domains_standard_verifiers_and_proactive_refresh() {
    let chain_id = Checksum256([0x19; 32]);
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 4).expect("bootstrap 2-of-3 DKG");
    let caller = Name::from_str("alice").unwrap();
    let msg_hash: [u8; 32] = Sha3_256::digest(b"cross-chain settlement payload").into();

    let orig_ecdsa_root = coord.ecdsa_root_pk();
    let orig_ed_root = coord.ed25519_root_pk();
    let orig_bls_root = coord.bls_root_pk();

    // --- Domain 0: Presignature-free 3-round secp256k1 ECDSA ---
    let tweak_eth = derive_tweak(&chain_id, caller, "ethereum/0");
    let child_k1_pt = derive_secp256k1_child_pk(&orig_ecdsa_root, &tweak_eth);
    let child_k1_sec1: [u8; 33] = Secp256k1::point_to_bytes(&child_k1_pt).try_into().unwrap();

    // Verify Antelope zero-fork on-chain `k1_recover` additive key derivation trick matches
    // `child_k1_sec1` bit-for-bit!
    {
        let root_aff = k256::AffinePoint::from(orig_ecdsa_root);
        let root_x = root_aff.x();
        let root_y_odd: bool = root_aff.y_is_odd().into();
        let r_scalar =
            <k256::Scalar as k256::elliptic_curve::ops::Reduce<k256::FieldBytes>>::reduce(&root_x);
        let eps = secp256k1_tweak_scalar(&tweak_eth);
        let z = -(eps * r_scalar);
        let mut fake_compact = [0u8; 65];
        fake_compact[0] = 31 + u8::from(root_y_odd);
        fake_compact[1..33].copy_from_slice(&root_x);
        fake_compact[33..65].copy_from_slice(&root_x);
        let mut z_bytes = [0u8; 32];
        z_bytes.copy_from_slice(&z.to_bytes());
        let recovered_child = recover_k1(
            &Checksum256(z_bytes),
            &fake_compact,
            CanonicalCheckMode::AllowNonCanonicalK1,
        )
        .expect("on-chain k1_recover AKD trick");
        assert_eq!(recovered_child, child_k1_sec1);
    }

    for subset in [&[1u16, 2][..], &[1, 3][..], &[2, 3][..]] {
        let (sig, _resp) = coord
            .sign_ecdsa(subset, caller, "ethereum/0", &msg_hash, None)
            .expect("ECDSA threshold sign");
        // 1. Direct k256 recovery verification
        let (ksig, recid) = sig.to_k256().unwrap();
        let vk = k256::ecdsa::VerifyingKey::recover_from_prehash(&msg_hash, &ksig, recid).unwrap();
        assert_eq!(vk.to_sec1_point(true).as_bytes(), &child_k1_sec1[..]);
        // 2. Direct antelope-crypto recover_k1 & verify_k1 verification
        let compact = sig.to_antelope_compact();
        assert_eq!(
            recover_k1(
                &Checksum256(msg_hash),
                &compact,
                CanonicalCheckMode::AllowNonCanonicalK1
            )
            .unwrap(),
            child_k1_sec1
        );
        assert!(
            verify_k1(
                &child_k1_sec1,
                &Checksum256(msg_hash),
                &compact,
                CanonicalCheckMode::AllowNonCanonicalK1
            )
            .unwrap()
        );
    }

    // --- Domain 1: RFC 9591 FROST 2-round Ed25519 ---
    let tweak_sol = derive_tweak(&chain_id, caller, "solana/0");
    let child_ed_bytes = derive_ed25519_child_pk(&orig_ed_root, &tweak_sol)
        .compress()
        .to_bytes();
    let sol_msg = b"solana blockhash + transfer instruction";
    for subset in [&[1u16, 2][..], &[1, 3][..], &[2, 3][..]] {
        let (sig, _resp) = coord
            .sign_frost_ed25519(subset, caller, "solana/0", sol_msg, None)
            .expect("FROST Ed25519 sign");
        let arr = sig.to_array().unwrap();
        let vk = ed25519_dalek::VerifyingKey::from_bytes(&child_ed_bytes).unwrap();
        vk.verify_strict(sol_msg, &ed25519_dalek::Signature::from_bytes(&arr))
            .expect("ed25519-dalek strict verify");
        assert!(verify_ed25519(&child_ed_bytes, sol_msg, &arr).unwrap());
    }

    // --- Domain 2: 1-round BLS12-381 publicly verifiable CKD ---
    let app_id = derive_app_id(&chain_id, caller, "tee-vault/0");
    let eph_a = CkdEphemeralKeypair::generate().unwrap();
    let (enc_a, resp_a) = coord
        .derive_ckd(&[1, 2], caller, "tee-vault/0", &eph_a.public, None)
        .expect("CKD derive {1,2}");
    enc_a
        .verify_publicly(&orig_bls_root, &app_id, &eph_a.public)
        .expect("public pairing verification");
    let key_a = eph_a
        .decrypt_and_verify(&orig_bls_root, &app_id, &enc_a)
        .expect("caller unblinding");
    // Verify Spring BLS_PRIMITIVES2 LE byte sizes (G1 = 96B, G2 = 192B).
    assert_eq!(g1_to_spring_le(&enc_a.big_y).len(), 96);
    assert_eq!(g2_to_spring_le(&orig_bls_root).len(), 192);
    assert!(matches!(resp_a.output, ThresholdOutput::CkdBls12381 { .. }));

    let eph_b = CkdEphemeralKeypair::generate().unwrap();
    let (enc_b, _) = coord
        .derive_ckd(&[2, 3], caller, "tee-vault/0", &eph_b.public, None)
        .expect("CKD derive {2,3}");
    let key_b = eph_b
        .decrypt_and_verify(&orig_bls_root, &app_id, &enc_b)
        .expect("caller B unblinding");
    assert_eq!(key_a.symmetric_key, key_b.symmetric_key);
    assert_eq!(key_a.compressed_g1, key_b.compressed_g1);

    // --- GHSA-wgq8-vr6r-mqxm: refresh MUST reject threshold changes ---
    assert_eq!(
        coord.proactive_refresh_all(3).unwrap_err(),
        MpcError::ThresholdChangeRejected { old: 2, new: 3 }
    );
    assert_eq!(
        coord.proactive_refresh_all(1).unwrap_err(),
        MpcError::ThresholdChangeRejected { old: 2, new: 1 }
    );

    // --- Proactive refresh with same threshold preserves all 3 root pubkeys & signing works ---
    let new_epoch = coord.proactive_refresh_all(2).expect("proactive refresh");
    assert_eq!(new_epoch, 1);
    assert_eq!(coord.ecdsa_root_pk(), orig_ecdsa_root);
    assert_eq!(coord.ed25519_root_pk(), orig_ed_root);
    assert_eq!(coord.bls_root_pk(), orig_bls_root);

    let (sig_ecdsa_post, _) = coord
        .sign_ecdsa(&[1, 3], caller, "ethereum/0", &msg_hash, None)
        .expect("post-refresh ECDSA");
    sig_ecdsa_post
        .verify_against(&child_k1_sec1, &msg_hash)
        .unwrap();

    let (sig_ed_post, _) = coord
        .sign_frost_ed25519(&[2, 3], caller, "solana/0", sol_msg, None)
        .expect("post-refresh FROST");
    sig_ed_post
        .verify_against(&child_ed_bytes, sol_msg)
        .unwrap();

    let eph_c = CkdEphemeralKeypair::generate().unwrap();
    let (enc_c, _) = coord
        .derive_ckd(&[1, 3], caller, "tee-vault/0", &eph_c.public, None)
        .expect("post-refresh CKD");
    let key_c = eph_c
        .decrypt_and_verify(&orig_bls_root, &app_id, &enc_c)
        .unwrap();
    assert_eq!(key_a.symmetric_key, key_c.symmetric_key);
}

#[test]
fn dishonest_majority_3of3_ot_ecdsa_frost_and_ckd_work() {
    let chain_id = Checksum256([0x33; 32]);
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 3, 3, 1).expect("3-of-3 DKG");
    let caller = Name::from_str("treasury").unwrap();
    let hash: [u8; 32] = Sha3_256::digest(b"3-of-3 unanimous tx").into();

    // Subset of size 2 (< threshold 3) MUST fail!
    assert!(
        coord
            .sign_ecdsa(&[1, 2], caller, "btc/0", &hash, None)
            .is_err()
    );
    assert!(
        coord
            .sign_frost_ed25519(&[1, 2], caller, "sol/0", &hash, None)
            .is_err()
    );

    // Unanimous 3-of-3 succeeds across all 3 domains.
    let (ecdsa_sig, _) = coord
        .sign_ecdsa(&[1, 2, 3], caller, "btc/0", &hash, None)
        .expect("3-of-3 ECDSA");
    let tweak_btc = derive_tweak(&chain_id, caller, "btc/0");
    let pk_btc: [u8; 33] = Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(
        &coord.ecdsa_root_pk(),
        &tweak_btc,
    ))
    .try_into()
    .unwrap();
    ecdsa_sig.verify_against(&pk_btc, &hash).unwrap();

    let (ed_sig, _) = coord
        .sign_frost_ed25519(&[1, 2, 3], caller, "sol/0", &hash, None)
        .expect("3-of-3 FROST");
    let tweak_sol = derive_tweak(&chain_id, caller, "sol/0");
    let pk_sol = derive_ed25519_child_pk(&coord.ed25519_root_pk(), &tweak_sol)
        .compress()
        .to_bytes();
    ed_sig.verify_against(&pk_sol, &hash).unwrap();

    let eph = CkdEphemeralKeypair::generate().unwrap();
    let (enc, _) = coord
        .derive_ckd(&[1, 2, 3], caller, "tee/0", &eph.public, None)
        .expect("3-of-3 CKD");
    let app_id = derive_app_id(&chain_id, caller, "tee/0");
    eph.decrypt_and_verify(&coord.bls_root_pk(), &app_id, &enc)
        .unwrap();
}

#[test]
fn savanna_action_proof_observer_accepts_finalized_and_rejects_unfinalized_and_all_forgeries() {
    let chain_id = Checksum256([0x7c; 32]);
    let mut devnet = SavannaDevnet::new(chain_id).expect("devnet");

    // Wrong chain_id at bootstrap MUST be rejected!
    let wrong_chain_cfg = ObserverConfig::default_for_chain(Checksum256([0x7d; 32]));
    assert!(
        SavannaMpcObserver::from_bootstrap_json(wrong_chain_cfg, &devnet.genesis_bootstrap_json)
            .is_err()
    );

    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 2).expect("coord");
    let obs = SavannaMpcObserver::from_bootstrap_json(
        ObserverConfig::default_for_chain(chain_id),
        &devnet.genesis_bootstrap_json,
    )
    .expect("bootstrap observer");
    coord.attach_observer(obs).unwrap();

    let alice = Name::from_str("alice").unwrap();
    let digest0 = Checksum256(Sha3_256::digest(b"eth-tx-101").into());
    let digest1 = Checksum256(Sha3_256::digest(b"sol-tx-101").into());
    // PRR-017: a CKD request's payload_hash commits to the requester's blinding key.
    let ckd_eph = CkdEphemeralKeypair::generate().unwrap();
    let digest2 = Checksum256(ckd_eph.public.request_payload_hash());

    let p0 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "eth/main".into(),
        payload_hash: digest0,
        callback_contract: Name::from_str("defi.vault").unwrap(),
        callback_action: Name::from_str("onsig").unwrap(),
    };
    let p1 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_FROST_ED25519,
        path: "sol/main".into(),
        payload_hash: digest1,
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let p2 = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_CKD_BLS12381,
        path: "enclave/0".into(),
        payload_hash: digest2,
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };

    // Block #101 contains all 3 requests + a non-MPC distractor action to exercise multi-leaf Merkle.
    let distractor = antelope_primitives::Action {
        account: Name::from_str("eosio.token").unwrap(),
        name: Name::from_str("transfer").unwrap(),
        authorization: vec![antelope_primitives::PermissionLevel {
            actor: alice,
            permission: Name::from_str("active").unwrap(),
        }],
        data: vec![1, 2, 3, 4],
    };
    let b101 = devnet
        .produce_block(
            vec![
                (distractor, Vec::new()),
                (SavannaDevnet::build_sign_action(&p0).unwrap(), Vec::new()),
                (SavannaDevnet::build_sign_action(&p1).unwrap(), Vec::new()),
                (SavannaDevnet::build_sign_action(&p2).unwrap(), Vec::new()),
            ],
            false,
        )
        .unwrap();
    // Block #102 carries Strong QC on #101 (LIB is still 100 -> #101 is NOT yet finalized!).
    let b102 = devnet.produce_block(Vec::new(), true).unwrap();
    // Block #103 carries Strong QC on #102 -> 2-chain Savanna finality advances LIB to #101!
    let b103 = devnet.produce_block(Vec::new(), true).unwrap();

    {
        let obs = coord.observer_mut().unwrap();
        obs.apply_signed_block_bytes(&b101.raw_signed_block)
            .unwrap();
        let s102 = obs
            .apply_signed_block_bytes(&b102.raw_signed_block)
            .unwrap();
        assert!(s102.qc_verified);
        assert_eq!(s102.new_lib, 100);
    }

    let env0 = devnet.build_sign_proof_envelope(101, 1).unwrap();
    let env1 = devnet.build_sign_proof_envelope(101, 2).unwrap();
    let env2 = devnet.build_sign_proof_envelope(101, 3).unwrap();
    let distractor_env = devnet.build_sign_proof_envelope(101, 0).unwrap();

    // Unfinalized block (#101 > LIB #100) MUST be rejected!
    let unfin_err = coord.observe_and_sign(&[1, 2], &env0, None).unwrap_err();
    assert!(
        unfin_err.to_string().contains("not yet finalized"),
        "expected unfinalized error, got {unfin_err}"
    );

    // Apply block #103 -> LIB advances to #101!
    {
        let s103 = coord
            .observer_mut()
            .unwrap()
            .apply_signed_block_bytes(&b103.raw_signed_block)
            .unwrap();
        assert!(s103.qc_verified);
        assert!(s103.lib_advanced);
        assert_eq!(s103.new_lib, 101);
    }

    // --- Adversarial forged proofs MUST ALL be rejected atomically (without burning replay slot) ---
    // 1. Non-mpc.signer contract action (`eosio.token::transfer`)
    assert!(
        coord
            .observe_and_sign(&[1, 2], &distractor_env, None)
            .is_err()
    );

    // 2. Wrong chain_id on envelope
    let mut bad = env0.clone();
    bad.chain_id.0[0] ^= 0x01;
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // 3. Tampered action payload (path / payload_hash)
    let mut bad = env0.clone();
    bad.action.data[0] ^= 0x01;
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // 4. Forged receipt receiver
    let mut bad = env0.clone();
    bad.receipt.receiver = Name::from_str("evil.acct").unwrap();
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // 5. Tampered proof receipt_digest
    let mut bad = env0.clone();
    bad.proof.receipt_digest.0[31] ^= 0x80;
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // 6. Tampered finality_leaf.action_mroot
    let mut bad = env0.clone();
    bad.proof.finality_leaf.action_mroot.0[0] ^= 0xff;
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // 7. Tampered Merkle sibling in action_proof
    let mut bad = env0.clone();
    bad.proof.action_proof.steps[0].sibling.0[0] ^= 0x01;
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // 8. Tampered pre_validation_tree
    let mut bad = env0.clone();
    bad.proof.pre_validation_tree.trees[0].0[0] ^= 0x01;
    assert!(coord.observe_and_sign(&[1, 2], &bad, None).is_err());

    // --- Honest finalized envelopes verify and sign across all 3 domains! ---
    let r0 = coord
        .observe_and_sign(&[1, 2], &env0, None)
        .expect("ECDSA observed");
    assert_eq!(r0.domain_id, DOMAIN_ECDSA_SECP256K1);
    assert_eq!(r0.request_key, "101:2");
    if let ThresholdOutput::EcdsaSecp256k1 { signature, .. } = &r0.output {
        let pk: [u8; 33] = hex::decode(&r0.derived_public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        signature.verify_against(&pk, digest0.as_bytes()).unwrap();
    } else {
        panic!("expected ECDSA output");
    }

    // Duplicate replay of env0 MUST be rejected!
    assert!(coord.observe_and_sign(&[1, 2], &env0, None).is_err());

    let r1 = coord
        .observe_and_sign(&[1, 3], &env1, None)
        .expect("FROST observed");
    assert_eq!(r1.domain_id, DOMAIN_FROST_ED25519);
    if let ThresholdOutput::FrostEd25519 { signature, .. } = &r1.output {
        let pk: [u8; 32] = hex::decode(&r1.derived_public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        signature.verify_against(&pk, digest1.as_bytes()).unwrap();
    } else {
        panic!("expected FROST output");
    }

    // A front-runner replaying the public proof with its own blinding key gets nothing, and the
    // failed attempt does not burn the requester's replay slot.
    let thief = CkdEphemeralKeypair::generate().unwrap();
    let err = coord
        .observe_and_sign(&[2, 3], &env2, Some(&thief.public))
        .expect_err("unbound CKD blinding key must be refused");
    assert!(err.to_string().contains("not bound"), "{err}");
    let r2 = coord
        .observe_and_sign(&[2, 3], &env2, Some(&ckd_eph.public))
        .expect("CKD observed");
    assert_eq!(r2.domain_id, DOMAIN_CKD_BLS12381);
    assert!(matches!(r2.output, ThresholdOutput::CkdBls12381 { .. }));
}

#[test]
fn http_service_serves_status_derived_keys_observed_signatures_and_enforces_refresh_guard() {
    let chain_id = Checksum256([0x99; 32]);
    let mut devnet = SavannaDevnet::new(chain_id).unwrap();
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 2).unwrap();
    let obs = SavannaMpcObserver::from_bootstrap_json(
        ObserverConfig::default_for_chain(chain_id),
        &devnet.genesis_bootstrap_json,
    )
    .unwrap();
    coord.attach_observer(obs).unwrap();

    let payload = SignActionPayload {
        caller: Name::from_str("bob").unwrap(),
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "base/0".into(),
        payload_hash: Checksum256(Sha3_256::digest(b"http-e2e-tx").into()),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let b101 = devnet
        .produce_block(
            vec![(
                SavannaDevnet::build_sign_action(&payload).unwrap(),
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
    let mut server = MpcHttpServer::start("127.0.0.1:0", shared).expect("start http server");
    let addr = server.local_addr().to_string();

    // 1. GET /v1/mpc/status
    let (code, body) = http_request(&addr, "GET", "/v1/mpc/status", None);
    assert_eq!(code, 200);
    let status: CoordinatorStatus = serde_json::from_str(&body).unwrap();
    assert_eq!(status.domains.len(), 3);
    assert_eq!(status.threshold, 2);
    assert_eq!(
        status
            .observer
            .as_ref()
            .unwrap()
            .last_irreversible_block_num,
        101
    );

    // 2. GET /v1/mpc/public_key
    let (code, body) = http_request(
        &addr,
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=bob&path=base/0",
        None,
    );
    assert_eq!(code, 200);
    let pk_resp: DerivedPublicKeyResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(pk_resp.derived_public_key_hex.len(), 66);

    // 3. POST /v1/mpc/observe_and_sign with tampered proof -> 400
    let mut bad_env = env.clone();
    bad_env.proof.receipt_digest.0[0] ^= 0x01;
    let (code, _) = http_request(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&serde_json::to_string(&bad_env).unwrap()),
    );
    assert_eq!(code, 400);

    // 4. POST /v1/mpc/observe_and_sign with valid finalized proof -> 200
    let (code, body) = http_request(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&serde_json::to_string(&env).unwrap()),
    );
    assert_eq!(code, 200, "observe_and_sign failed: {body}");
    let signed: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(
        signed.derived_public_key_hex,
        pk_resp.derived_public_key_hex
    );
    assert_eq!(signed.request_key, "101:1");

    // 5. Mode 2 off-chain fetch: GET /v1/mpc/signature/101:1 -> 200 identical payload
    let (code, body) = http_request(&addr, "GET", "/v1/mpc/signature/101:1", None);
    assert_eq!(code, 200);
    let fetched: SignedResponse = serde_json::from_str(&body).unwrap();
    assert_eq!(fetched, signed);

    // 6. POST /v1/mpc/refresh enforcing GHSA-wgq8-vr6r-mqxm
    let (code, err_body) = http_request(
        &addr,
        "POST",
        "/v1/mpc/refresh",
        Some(r#"{"new_threshold": 3}"#),
    );
    assert_eq!(code, 400);
    assert!(err_body.contains("GHSA-wgq8-vr6r-mqxm"));

    let (code, ok_body) = http_request(
        &addr,
        "POST",
        "/v1/mpc/refresh",
        Some(r#"{"new_threshold": 2}"#),
    );
    assert_eq!(code, 200);
    assert!(ok_body.contains(r#""epoch":1"#));

    server.shutdown();
}

#[test]
fn proactive_refresh_direct_api_rejects_threshold_change_for_all_curves() {
    let p = [1u16, 2, 3];
    let k1 = antelope_mpc::dkg::run_pedersen_dkg::<Secp256k1>(2, &p, 0).unwrap();
    let ed = antelope_mpc::dkg::run_pedersen_dkg::<Ed25519>(2, &p, 0).unwrap();
    let bls = antelope_mpc::dkg::run_pedersen_dkg::<Bls12381G2>(2, &p, 0).unwrap();

    assert_eq!(
        proactive_refresh(&k1, 3).unwrap_err(),
        MpcError::ThresholdChangeRejected { old: 2, new: 3 }
    );
    assert_eq!(
        proactive_refresh(&ed, 1).unwrap_err(),
        MpcError::ThresholdChangeRejected { old: 2, new: 1 }
    );
    assert_eq!(
        proactive_refresh(&bls, 3).unwrap_err(),
        MpcError::ThresholdChangeRejected { old: 2, new: 3 }
    );
}
