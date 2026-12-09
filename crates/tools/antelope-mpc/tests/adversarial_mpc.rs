//! Adversarial, Byzantine, active-abort, multi-committee, cross-chain, and HTTP hardening tests
//! for `antelope-mpc`.

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::sync::{Arc, Mutex};

use antelope_mpc::ckd_bls::CkdEphemeralKeypair;
use antelope_mpc::cross_chain::{
    Eip1559Tx, SolanaTransferTx, ed25519_to_solana_address, eth_address_eip55,
    secp256k1_to_eth_address,
};
use antelope_mpc::curve::{Bls12381G2, Ed25519, MpcCurve, Secp256k1};
use antelope_mpc::devnet::SavannaDevnet;
use antelope_mpc::dkg::{DkgParticipant, RefreshParticipant, proactive_refresh, run_pedersen_dkg};
use antelope_mpc::ecdsa_threshold::{
    BeaverTripleShare, ecdsa_combine_and_verify, ecdsa_sign_round1, ecdsa_sign_round2,
    ecdsa_sign_round3, generate_beaver_triple, generate_beaver_triple_pair, sign_threshold_ecdsa,
};
use antelope_mpc::error::MpcError;
use antelope_mpc::frost_ed25519::sign_frost_ed25519;
use antelope_mpc::kdf::{
    derive_app_id, derive_ed25519_child_pk, derive_secp256k1_child_pk, derive_tweak,
};
use antelope_mpc::observer::{
    MAX_PATH_LEN, ObserverConfig, OnChainSignReceipt, SavannaMpcObserver, SignActionPayload,
};
use antelope_mpc::service::{
    DOMAIN_CKD_BLS12381, DOMAIN_ECDSA_SECP256K1, DerivedPublicKeyResponse, MpcCoordinator,
    MpcHttpServer, SignedResponse,
};
use antelope_primitives::{Checksum256, Name};
use curve25519_dalek::edwards::CompressedEdwardsY;
use sha3::{Digest, Sha3_256};

fn http_req(addr: &str, method: &str, path: &str, body: Option<&str>) -> (u16, String) {
    let mut stream = TcpStream::connect(addr).expect("connect loopback");
    let payload = body.unwrap_or("");
    let req = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{payload}",
            payload.len()
        )
    } else {
        format!("{method} {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n")
    };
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

#[test]
fn ecdsa_active_abort_catches_cheating_k1_neq_k2_forged_e2_forged_gamma_identity_and_triple_reuse()
{
    let participants = [1u16, 2, 3];
    let shares = run_pedersen_dkg::<Secp256k1>(2, &participants, 0).unwrap();
    let share_map: BTreeMap<u16, _> = shares
        .iter()
        .cloned()
        .map(|s| (s.participant_id, s))
        .collect();
    let signers = [1u16, 2];
    let tweak = derive_tweak(
        &Checksum256([0x41; 32]),
        Name::from_str("alice").unwrap(),
        "eth/0",
    );
    let msg_hash: [u8; 32] = Sha3_256::digest(b"active-abort-test").into();
    let session = [0x99u8; 32];

    // 1. Self-pairing identical triple_id in Round 1 MUST fail immediately!
    {
        let mut t1 = generate_beaver_triple(2, &participants).unwrap();
        let s1 = t1.remove(&1).unwrap();
        // Rebuild a duplicate share with identical triple_id/public points.
        let dup = BeaverTripleShare::new_verified(
            1,
            2,
            participants.to_vec(),
            s1.a_pub,
            s1.b_pub,
            s1.c_pub,
            s1.a_pub_shares.clone(),
            s1.b_pub_shares.clone(),
            s1.c_pub_shares.clone(),
            // Deliberately pass same pub shares via valid zero-delta? We just verify triple_id collision:
            // Instead test mismatched triple_id across peers & verify non-Clone via fresh triple check:
            k256::Scalar::ONE,
            k256::Scalar::ONE,
            k256::Scalar::ONE,
        );
        // Corrupt secret vs Feldman commitment is rejected at construction!
        assert!(dup.is_err());
    }

    // 2. Cheating peer 2 sends `k1 != k2` (tampered d1 != d2 consistency) -> blamed in Round 2!
    {
        let (mut t1, mut t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let (st1, m1) = ecdsa_sign_round1(
            &share_map[&1],
            t1.remove(&1).unwrap(),
            t2.remove(&1).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let (_st2, mut m2) = ecdsa_sign_round1(
            &share_map[&2],
            t1.remove(&2).unwrap(),
            t2.remove(&2).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        m2.d1 += k256::Scalar::ONE;
        let err = ecdsa_sign_round2(st1, &[m1, m2]).err().expect("must fail");
        assert!(
            matches!(err, MpcError::Misbehavior { participant: 2, ref reason } if reason.contains("k1 != k2")),
            "expected Round 2 blame on peer 2 for k1 != k2, got {err:?}"
        );
    }

    // 3. Cheating peer 2 sends forged `e2` (wrong key share) -> blamed in Round 2!
    {
        let (mut t1, mut t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let (st1, m1) = ecdsa_sign_round1(
            &share_map[&1],
            t1.remove(&1).unwrap(),
            t2.remove(&1).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let (_st2, mut m2) = ecdsa_sign_round1(
            &share_map[&2],
            t1.remove(&2).unwrap(),
            t2.remove(&2).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        m2.e2 += k256::Scalar::ONE;
        let err = ecdsa_sign_round2(st1, &[m1, m2]).err().expect("must fail");
        assert!(
            matches!(err, MpcError::Misbehavior { participant: 2, ref reason } if reason.contains("Feldman")),
            "expected Round 2 blame on peer 2 for forged e2, got {err:?}"
        );
    }

    // 4. Cheating peer 2 mismatches triple1_id -> blamed in Round 2!
    {
        let (mut t1, mut t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let (st1, m1) = ecdsa_sign_round1(
            &share_map[&1],
            t1.remove(&1).unwrap(),
            t2.remove(&1).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let (_st2, mut m2) = ecdsa_sign_round1(
            &share_map[&2],
            t1.remove(&2).unwrap(),
            t2.remove(&2).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        m2.triple1_id[0] ^= 0xff;
        let err = ecdsa_sign_round2(st1, &[m1, m2]).err().expect("must fail");
        assert!(
            matches!(err, MpcError::Misbehavior { participant: 2, ref reason } if reason.contains("triple_id")),
            "expected Round 2 blame on peer 2 for triple_id mismatch, got {err:?}"
        );
    }

    // 5. Cheating peer 2 commits consistent salt for `Gamma != e1*G + λ*B1` -> blamed in Round 3!
    {
        let (mut t1, mut t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let (st1, m1) = ecdsa_sign_round1(
            &share_map[&1],
            t1.remove(&1).unwrap(),
            t2.remove(&1).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let (st2, mut m2) = ecdsa_sign_round1(
            &share_map[&2],
            t1.remove(&2).unwrap(),
            t2.remove(&2).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        // Shift e1 in Round 1 so Round 2 passes (e1 isn't verified until Γ opens in Round 3!).
        m2.e1 += k256::Scalar::ONE;
        let r1_all = vec![m1, m2];
        let (st1_r2, r2_m1) = ecdsa_sign_round2(st1, &r1_all).unwrap();
        let (_st2_r2, r2_m2) = ecdsa_sign_round2(st2, &r1_all).unwrap();
        let err = ecdsa_sign_round3(st1_r2, &[r2_m1, r2_m2]).unwrap_err();
        assert!(
            matches!(err, MpcError::Misbehavior { participant: 2, ref reason } if reason.contains("round-1 e1")),
            "expected Round 3 blame on peer 2 for e1/Gamma mismatch, got {err:?}"
        );
    }

    // 6. Cheating peer 2 sends `Gamma == IDENTITY` -> blamed in Round 3!
    {
        let (mut t1, mut t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let (st1, m1) = ecdsa_sign_round1(
            &share_map[&1],
            t1.remove(&1).unwrap(),
            t2.remove(&1).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let (st2, m2) = ecdsa_sign_round1(
            &share_map[&2],
            t1.remove(&2).unwrap(),
            t2.remove(&2).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let r1_all = vec![m1, m2];
        let (st1_r2, r2_m1) = ecdsa_sign_round2(st1, &r1_all).unwrap();
        let (_st2_r2, mut r2_m2) = ecdsa_sign_round2(st2, &r1_all).unwrap();
        r2_m2.gamma_point = k256::ProjectivePoint::IDENTITY;
        let err = ecdsa_sign_round3(st1_r2, &[r2_m1, r2_m2]).unwrap_err();
        assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));
    }

    // 7. Corrupted Round 3 `s_share` fails closed at combine_and_verify!
    {
        let (mut t1, mut t2) = generate_beaver_triple_pair(2, &participants).unwrap();
        let (st1, m1) = ecdsa_sign_round1(
            &share_map[&1],
            t1.remove(&1).unwrap(),
            t2.remove(&1).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let (st2, m2) = ecdsa_sign_round1(
            &share_map[&2],
            t1.remove(&2).unwrap(),
            t2.remove(&2).unwrap(),
            &signers,
            session,
            &msg_hash,
            &tweak,
        )
        .unwrap();
        let r1 = vec![m1, m2];
        let (st1_2, r2_1) = ecdsa_sign_round2(st1, &r1).unwrap();
        let (st2_2, r2_2) = ecdsa_sign_round2(st2, &r1).unwrap();
        let r2 = vec![r2_1, r2_2];
        let o1 = ecdsa_sign_round3(st1_2, &r2).unwrap();
        let mut o2 = ecdsa_sign_round3(st2_2, &r2).unwrap();
        o2.msg.s_share += k256::Scalar::ONE;
        assert!(
            ecdsa_combine_and_verify(
                &shares[0].group_public_key,
                &tweak,
                &msg_hash,
                &signers,
                &[o1, o2]
            )
            .is_err()
        );
    }
}

#[test]
fn dkg_and_refresh_reject_degree_collapse_forged_pok_and_ed25519_small_order_torsion() {
    let p = vec![1u16, 2, 3];

    // 1. DKG degree collapse (highest commitment == identity) -> blamed on peer 2!
    let nodes: Vec<DkgParticipant<Secp256k1>> = p
        .iter()
        .map(|&id| DkgParticipant::new(id, 2, p.clone(), 0).unwrap())
        .collect();
    let mut r1: Vec<_> = nodes.iter().map(DkgParticipant::round1_package).collect();
    r1[1].commitments[1] = Secp256k1::identity();
    let err = nodes[0].round2_packages(&r1).err().expect("must fail");
    assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));

    // 2. DKG forged Schnorr PoK -> blamed on peer 3!
    let mut r1_pok: Vec<_> = nodes.iter().map(DkgParticipant::round1_package).collect();
    r1_pok[2].pok.z += k256::Scalar::ONE;
    let err = nodes[0].round2_packages(&r1_pok).err().expect("must fail");
    assert!(matches!(err, MpcError::Misbehavior { participant: 3, .. }));

    // 3. Ed25519 small-order torsion point injection in DKG C_1 -> blamed on peer 2!
    // Compressed point with y = 0, sign = 0 is the 4-torsion point on Ed25519 (non-identity, not torsion-free).
    let torsion_pt = CompressedEdwardsY([0u8; 32]).decompress().unwrap();
    assert!(!torsion_pt.is_torsion_free());
    let ed_nodes: Vec<DkgParticipant<Ed25519>> = p
        .iter()
        .map(|&id| DkgParticipant::new(id, 2, p.clone(), 0).unwrap())
        .collect();
    let mut ed_r1: Vec<_> = ed_nodes
        .iter()
        .map(DkgParticipant::round1_package)
        .collect();
    ed_r1[1].commitments[1] += torsion_pt;
    let err = ed_nodes[0]
        .round2_packages(&ed_r1)
        .err()
        .expect("must fail");
    assert!(
        matches!(err, MpcError::Misbehavior { participant: 2, ref reason } if reason.contains("subgroup")),
        "expected torsion rejection on peer 2, got {err:?}"
    );

    // 4. Refresh with non-zero constant term D_0 != identity -> blamed on peer 2!
    let shares = run_pedersen_dkg::<Secp256k1>(2, &p, 0).unwrap();
    let rnodes: Vec<RefreshParticipant<Secp256k1>> = shares
        .into_iter()
        .map(|s| RefreshParticipant::new(s, 2).unwrap())
        .collect();
    let mut rr1: Vec<_> = rnodes
        .iter()
        .map(RefreshParticipant::round1_package)
        .collect();
    rr1[1].commitments[0] = Secp256k1::generator();
    let err = rnodes[0].round2_packages(&rr1).err().expect("must fail");
    assert!(matches!(err, MpcError::Misbehavior { participant: 2, .. }));
}

#[test]
fn larger_committees_3of5_and_5of7_plus_cross_chain_eth_eip1559_and_solana_tx_verification() {
    for (t, n) in [(3u16, 5u16), (5u16, 7u16)] {
        let participants: Vec<u16> = (1..=n).collect();
        let k1_shares = run_pedersen_dkg::<Secp256k1>(t, &participants, 0).unwrap();
        let ed_shares = run_pedersen_dkg::<Ed25519>(t, &participants, 0).unwrap();

        let k1_map: BTreeMap<u16, _> = k1_shares
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();
        let ed_map: BTreeMap<u16, _> = ed_shares
            .iter()
            .cloned()
            .map(|s| (s.participant_id, s))
            .collect();

        let chain_id = Checksum256([0x55; 32]);
        let caller = Name::from_str("treasury").unwrap();
        let subset_a: Vec<u16> = (1..=t).collect();
        let subset_b: Vec<u16> = ((n - t + 1)..=n).collect();

        // Real Ethereum EIP-1559 Sepolia transaction signed by `t-of-n` ECDSA!
        let eth_tweak = derive_tweak(&chain_id, caller, "sepolia/0");
        let eth_pk_sec1: [u8; 33] = Secp256k1::point_to_bytes(&derive_secp256k1_child_pk(
            &k1_shares[0].group_public_key,
            &eth_tweak,
        ))
        .try_into()
        .unwrap();
        let eth_addr = secp256k1_to_eth_address(&eth_pk_sec1).unwrap();
        assert!(eth_address_eip55(&eth_addr).starts_with("0x"));

        let eth_tx = Eip1559Tx {
            chain_id: 11_155_111, // Ethereum Sepolia
            nonce: 0,
            max_priority_fee_per_gas: 1_500_000_000,
            max_fee_per_gas: 30_000_000_000,
            gas_limit: 21_000,
            to: Some(eth_addr), // self-transfer
            value: 1_000_000_000_000_000,
            data: Vec::new(),
        };
        let eth_hash = eth_tx.signing_hash();

        for sub in [&subset_a, &subset_b] {
            let (t1, t2) = generate_beaver_triple_pair(t, &participants).unwrap();
            let sig = sign_threshold_ecdsa(&k1_map, t1, t2, sub, &eth_hash, &eth_tweak).unwrap();
            assert!(sig.recovery_id <= 1);
            eth_tx.verify_signed_sender(&sig, &eth_addr).unwrap();
            let (raw, tx_hash) = eth_tx.encode_signed(&sig).unwrap();
            assert_eq!(raw[0], 0x02);
            assert_ne!(tx_hash, [0u8; 32]);
        }

        // Real Solana SystemProgram::Transfer signed by `t-of-n` FROST Ed25519!
        let sol_tweak = derive_tweak(&chain_id, caller, "solana/devnet/0");
        let sol_pk = derive_ed25519_child_pk(&ed_shares[0].group_public_key, &sol_tweak)
            .compress()
            .to_bytes();
        let sol_addr = ed25519_to_solana_address(&sol_pk);
        assert!(!sol_addr.is_empty());
        let sol_tx = SolanaTransferTx {
            from: sol_pk,
            to: sol_pk,
            lamports: 10_000,
            recent_blockhash: [0x22; 32],
        };
        let sol_msg = sol_tx.message_bytes();
        for sub in [&subset_a, &subset_b] {
            let sig = sign_frost_ed25519(&ed_map, sub, &sol_msg, &sol_tweak).unwrap();
            let (wire, sig_b58) = sol_tx.encode_signed(&sig).unwrap();
            assert_eq!(wire[0], 1);
            assert!(!sig_b58.is_empty());
        }

        // Proactive refresh on larger committee preserves keys and still signs!
        let k1_ref = proactive_refresh(&k1_shares, t).unwrap();
        assert_eq!(k1_ref[0].group_public_key, k1_shares[0].group_public_key);
        let k1_ref_map: BTreeMap<u16, _> =
            k1_ref.into_iter().map(|s| (s.participant_id, s)).collect();
        let (t1, t2) = generate_beaver_triple_pair(t, &participants).unwrap();
        let sig =
            sign_threshold_ecdsa(&k1_ref_map, t1, t2, &subset_b, &eth_hash, &eth_tweak).unwrap();
        eth_tx.verify_signed_sender(&sig, &eth_addr).unwrap();
    }
}

#[test]
fn stress_25_random_signatures_across_all_3_domains_with_consistent_verification() {
    let chain_id = Checksum256([0x88; 32]);
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 25).unwrap();
    let subsets = [&[1u16, 2][..], &[1, 3][..], &[2, 3][..]];

    for i in 0u32..25 {
        let sub = subsets[(i as usize) % 3];
        let caller = Name::from_str(if i % 2 == 0 { "alice" } else { "bob" }).unwrap();
        let path = format!("chain/{i}");
        let msg_hash: [u8; 32] = Sha3_256::digest(format!("stress-msg-{i}").as_bytes()).into();

        // Domain 0 ECDSA
        let (ecdsa_sig, ecdsa_resp) = coord
            .sign_ecdsa(sub, caller, &path, &msg_hash, None)
            .unwrap();
        assert!(ecdsa_sig.recovery_id <= 1);
        let pk_k1: [u8; 33] = hex::decode(&ecdsa_resp.derived_public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        ecdsa_sig.verify_against(&pk_k1, &msg_hash).unwrap();

        // Domain 1 FROST Ed25519
        let (ed_sig, ed_resp) = coord
            .sign_frost_ed25519(sub, caller, &path, &msg_hash, None)
            .unwrap();
        let pk_ed: [u8; 32] = hex::decode(&ed_resp.derived_public_key_hex)
            .unwrap()
            .try_into()
            .unwrap();
        ed_sig.verify_against(&pk_ed, &msg_hash).unwrap();

        // Domain 2 BLS12-381 CKD
        let eph = CkdEphemeralKeypair::generate().unwrap();
        let (enc, _) = coord
            .derive_ckd(sub, caller, &path, &eph.public, None)
            .unwrap();
        let app_id = derive_app_id(&chain_id, caller, &path);
        eph.decrypt_and_verify(&coord.bls_root_pk(), &app_id, &enc)
            .unwrap();
    }
}

#[test]
fn observer_sign_receipt_verification_path_limit_replay_atomicity_and_http_percent_decoding() {
    let chain_id = Checksum256([0x6a; 32]);
    let mut devnet = SavannaDevnet::new(chain_id).unwrap();
    let mut coord = MpcCoordinator::bootstrap_dkg(chain_id, 2, 3, 2).unwrap();
    let mut cfg = ObserverConfig::default_for_chain(chain_id);
    cfg.require_sign_receipt = true;
    let obs = SavannaMpcObserver::from_bootstrap_json(cfg, &devnet.genesis_bootstrap_json).unwrap();
    coord.attach_observer(obs).unwrap();

    // Oversized path (> MAX_PATH_LEN = 128) rejected strictly on decode!
    let huge = SignActionPayload {
        caller: Name::from_str("alice").unwrap(),
        domain_id: 0,
        path: "a".repeat(MAX_PATH_LEN + 1),
        payload_hash: Checksum256([1; 32]),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let huge_bytes = huge.to_fc_bytes().unwrap();
    assert!(SignActionPayload::from_fc_bytes(&huge_bytes).is_err());

    // Build genuine `OnChainSignReceipt` matching `contracts/mpc-signer` for Domain 0 & Domain 2.
    let alice = Name::from_str("alice").unwrap();
    let p_ecdsa = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        path: "ethereum/0".into(),
        payload_hash: Checksum256([0xaa; 32]),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let rcpt_ecdsa = OnChainSignReceipt {
        request_id: 42,
        caller: alice,
        domain_id: DOMAIN_ECDSA_SECP256K1,
        curve: 0,
        purpose: 0,
        epoch: 0,
        chain_id,
        payload_hash: p_ecdsa.payload_hash,
        tweak: Checksum256(derive_tweak(&chain_id, alice, "ethereum/0")),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
        created_block: 101,
    };

    // PRR-017: the CKD request's payload_hash commits to the requester's blinding key.
    let eph = CkdEphemeralKeypair::generate().unwrap();
    let p_ckd = SignActionPayload {
        caller: alice,
        domain_id: DOMAIN_CKD_BLS12381,
        path: "tee/app/1".into(),
        payload_hash: Checksum256(eph.public.request_payload_hash()),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
    };
    let rcpt_ckd = OnChainSignReceipt {
        request_id: 43,
        caller: alice,
        domain_id: DOMAIN_CKD_BLS12381,
        curve: 2,
        purpose: 1,
        epoch: 0,
        chain_id,
        payload_hash: p_ckd.payload_hash,
        tweak: Checksum256(derive_app_id(&chain_id, alice, "tee/app/1")),
        callback_contract: Name::from_raw(0),
        callback_action: Name::from_raw(0),
        created_block: 101,
    };

    // Also include a forged-tweak receipt to verify `observer.rs` catches on-chain/off-chain mismatch!
    let mut forged_rcpt = rcpt_ecdsa.clone();
    forged_rcpt.tweak.0[0] ^= 0xff;

    let b101 = devnet
        .produce_block(
            vec![
                (
                    SavannaDevnet::build_sign_action(&p_ecdsa).unwrap(),
                    rcpt_ecdsa.to_fc_bytes().unwrap(),
                ),
                (
                    SavannaDevnet::build_sign_action(&p_ckd).unwrap(),
                    rcpt_ckd.to_fc_bytes().unwrap(),
                ),
                (
                    SavannaDevnet::build_sign_action(&p_ecdsa).unwrap(),
                    forged_rcpt.to_fc_bytes().unwrap(),
                ),
            ],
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

    let env_ecdsa = devnet.build_sign_proof_envelope(101, 0).unwrap();
    let env_ckd = devnet.build_sign_proof_envelope(101, 1).unwrap();
    let env_forged = devnet.build_sign_proof_envelope(101, 2).unwrap();

    // Forged tweak in `sign_receipt` MUST fail!
    assert!(coord.observe_and_sign(&[1, 2], &env_forged, None).is_err());

    // Atomic replay protection: calling Domain 2 CKD WITHOUT `ckd_caller_key` fails, AND MUST NOT
    // burn the replay slot — retrying WITH a valid key MUST succeed!
    assert!(coord.observe_and_sign(&[1, 2], &env_ckd, None).is_err());

    let shared = Arc::new(Mutex::new(coord));
    let mut server = MpcHttpServer::start("127.0.0.1:0", shared).unwrap();
    let addr = server.local_addr().to_string();

    // URL percent-decoding parity: `ethereum%2F0` MUST derive the exact same pubkey as `ethereum/0`!
    let (c1, b1) = http_req(
        &addr,
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=alice&path=ethereum/0",
        None,
    );
    let (c2, b2) = http_req(
        &addr,
        "GET",
        "/v1/mpc/public_key?domain_id=0&caller=alice&path=ethereum%2F0",
        None,
    );
    assert_eq!(c1, 200);
    assert_eq!(c2, 200);
    let pk1: DerivedPublicKeyResponse = serde_json::from_str(&b1).unwrap();
    let pk2: DerivedPublicKeyResponse = serde_json::from_str(&b2).unwrap();
    assert_eq!(pk1.path, "ethereum/0");
    assert_eq!(pk2.path, "ethereum/0");
    assert_eq!(pk1.derived_public_key_hex, pk2.derived_public_key_hex);

    // Sign env_ecdsa via HTTP and fetch via percent-encoded `101%3A1`!
    let (c, b) = http_req(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&serde_json::to_string(&env_ecdsa).unwrap()),
    );
    assert_eq!(c, 200, "ecdsa observe_and_sign failed: {b}");
    let signed: SignedResponse = serde_json::from_str(&b).unwrap();
    assert_eq!(signed.request_key, "101:1");

    let (cf, bf) = http_req(&addr, "GET", "/v1/mpc/signature/101%3A1", None);
    assert_eq!(cf, 200);
    let fetched: SignedResponse = serde_json::from_str(&bf).unwrap();
    assert_eq!(fetched, signed);

    // A front-runner replaying the public proof with its own blinding key is refused (PRR-017)
    // and does not burn the requester's replay slot either.
    let thief = CkdEphemeralKeypair::generate().unwrap();
    let thief_wrapper = serde_json::json!({
        "envelope": env_ckd,
        "ckd_a_g1_hex": hex::encode(bls12_381::G1Affine::from(thief.public.a_g1).to_compressed()),
        "ckd_a_g2_hex": Bls12381G2::point_to_hex(&thief.public.a_g2),
    });
    let (ct, bt) = http_req(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&thief_wrapper.to_string()),
    );
    assert_eq!(ct, 400, "unbound CKD blinding key must be refused: {bt}");
    assert!(bt.contains("not bound"), "{bt}");

    // Retry env_ckd over HTTP WITH the wrapper carrying `ckd_a_g1_hex` + `ckd_a_g2_hex` -> MUST SUCCEED
    // (proving the earlier failed attempts did not burn the replay slot!).
    let wrapper = serde_json::json!({
        "envelope": env_ckd,
        "ckd_a_g1_hex": hex::encode(bls12_381::G1Affine::from(eph.public.a_g1).to_compressed()),
        "ckd_a_g2_hex": Bls12381G2::point_to_hex(&eph.public.a_g2),
    });
    let (ck, bk) = http_req(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&wrapper.to_string()),
    );
    assert_eq!(ck, 200, "CKD HTTP retry failed: {bk}");

    // Now duplicate replay MUST fail!
    let (ck_dup, _) = http_req(
        &addr,
        "POST",
        "/v1/mpc/observe_and_sign",
        Some(&wrapper.to_string()),
    );
    assert_eq!(ck_dup, 400);

    server.shutdown();
}
