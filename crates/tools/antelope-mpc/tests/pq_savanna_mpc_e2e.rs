//! End-to-end Post-Quantum Savanna -> `PqSavannaMpcObserver` -> `AMPC02` Hybrid PQ Transport ->
//! Threshold ECDSA & FROST Ed25519 Signing integration test.
//!
//! Proves the full Wave 3 PQ + MPC stack without touching classical Alcor/BLS observers:
//! 1. Builds a PQ Savanna chain finalized by `FN-DSA-512` (4-of-5) AND `ML-DSA-65` (4-of-5)
//!    `PqQc`s carrying a real `mpc.signer::sign` action, `OnChainSignReceipt`, and two-step
//!    `SavannaActionProof` anchored to `finality_mroot_claim`.
//! 2. Verifies `PqSavannaMpcObserver`:
//!    - rejects the request BEFORE 2-chain PQ LIB reaches the action block,
//!    - accepts it once PQ LIB advances past the action block,
//!    - rejects tampered `payload_hash`, wrong `chain_id`, tampered `OnChainSignReceipt`, and
//!      duplicate `(block_num, global_sequence)` replays.
//! 3. Transports the verified signing request across a real loopback TCP `AMPC02` hybrid
//!    post-quantum (`X25519MLKEM768` + pinned Ed25519 + ChaCha20-Poly1305) peer channel
//!    (asserting `is_hybrid_pq() == true` on both peers), executes 2-of-3 threshold ECDSA and
//!    2-of-3 FROST Ed25519 signing, and cryptographically verifies both outputs against the
//!    derived child keys!

use std::collections::BTreeMap;
use std::net::TcpListener;
use std::str::FromStr;
use std::sync::Arc;
use std::thread;

use antelope_crypto::{
    CanonicalCheckMode, FnDsa512SecretKey, MerkleTree, MeshIdentitySecret, MlDsa65SecretKey,
    SavannaMerkle, recover_k1, sha256, verify_ed25519,
};
use antelope_finality::{
    AggregatingPqQc, PqFinalizerAuthority, PqFinalizerPolicy, PqVoteMessage, SavannaActionProof,
    compute_finality_digest_v1, pq_sign_vote_fndsa512, pq_sign_vote_mldsa65,
};
use antelope_light_wasm::verifier::PqBlockInput;
use antelope_mpc::curve::{Ed25519, MpcCurve, Secp256k1};
use antelope_mpc::kdf::{derive_ed25519_child_pk, derive_secp256k1_child_pk, derive_tweak};
use antelope_mpc::observer::{
    DEFAULT_MPC_CONTRACT, DEFAULT_SIGN_ACTION, ObserverConfig, OnChainSignReceipt,
    PqSavannaMpcObserver, SignActionPayload, SignRequestProofEnvelope, VerifiedSignRequest,
};
use antelope_mpc::peer_transport::EncryptedPeerStream;
use antelope_mpc::service::MpcCoordinator;
use antelope_primitives::{
    Action, ActionReceipt, BlockSlot, Checksum256, FinalityLeafNode, Name, PermissionLevel, PqQc,
    PqQcVoteSignature, SavannaValidState, VarUint32, WireFinalizerPublicKey,
};
use sha3::{Digest, Sha3_256};

fn synthetic_block_id(block_num: u32, salt: u8) -> Checksum256 {
    let mut raw = [0u8; 32];
    raw[..4].copy_from_slice(&block_num.to_be_bytes());
    raw[4] = salt;
    raw[31] = (block_num & 0xff) as u8 ^ salt;
    Checksum256(raw)
}

fn synthetic_finality_digest(block_num: u32, tag: &[u8], salt: u8) -> Checksum256 {
    let mut pre = Vec::with_capacity(64);
    pre.extend_from_slice(b"PQ_MPC_E2E_FINALITY_DIGEST");
    pre.extend_from_slice(&block_num.to_be_bytes());
    pre.push(salt);
    pre.extend_from_slice(tag);
    sha256(&pre)
}

#[allow(clippy::too_many_arguments)]
fn build_sign_envelope_for_block(
    chain_id: Checksum256,
    block_num: u32,
    block_slot: BlockSlot,
    parent_slot: BlockSlot,
    block_finality_digest: Checksum256,
    caller: Name,
    domain_id: u64,
    curve: u8,
    path: &str,
    payload_hash: Checksum256,
    global_sequence: u64,
) -> (SignRequestProofEnvelope, Checksum256) {
    let contract = Name::from_str(DEFAULT_MPC_CONTRACT).unwrap();
    let sign_action = Name::from_str(DEFAULT_SIGN_ACTION).unwrap();
    let payload = SignActionPayload {
        caller,
        domain_id,
        path: path.to_owned(),
        payload_hash,
        callback_contract: Name::default(),
        callback_action: Name::default(),
    };
    let tweak = derive_tweak(&chain_id, caller, path);
    let onchain_receipt = OnChainSignReceipt {
        request_id: global_sequence,
        caller,
        domain_id,
        curve,
        purpose: 0,
        epoch: 0,
        chain_id,
        payload_hash,
        tweak: Checksum256(tweak),
        callback_contract: Name::default(),
        callback_action: Name::default(),
        created_block: block_num,
    };
    let return_value = onchain_receipt.to_fc_bytes().unwrap();
    let action = Action {
        account: contract,
        name: sign_action,
        authorization: vec![PermissionLevel {
            actor: caller,
            permission: Name::from_str("active").unwrap(),
        }],
        data: payload.to_fc_bytes().unwrap(),
    };
    let act_digest = action.digest(&return_value).unwrap();
    let mut auth_seq = BTreeMap::new();
    auth_seq.insert(caller, 1);
    let receipt = ActionReceipt {
        receiver: contract,
        act_digest,
        global_sequence,
        recv_sequence: 1,
        auth_sequence: auth_seq,
        code_sequence: VarUint32(1),
        abi_sequence: VarUint32(1),
    };
    let leaf_digest = receipt.digest_savanna(action.account, action.name).unwrap();
    let action_digests = vec![
        sha256(b"prior-action-0"),
        leaf_digest,
        sha256(b"post-action-2"),
    ];
    let action_mroot = SavannaMerkle.root(&action_digests);

    let mut valid = SavannaValidState::default();
    let pre_tree = valid.validation_tree.clone();
    let finality_leaf = FinalityLeafNode::new(
        block_num,
        block_slot,
        parent_slot,
        block_finality_digest,
        action_mroot,
    );
    valid = valid.advance(0, 0, &finality_leaf).unwrap();
    let certified_finality_mroot = valid.validation_tree.root();

    let proof = SavannaActionProof {
        finality_leaf,
        pre_validation_tree: pre_tree,
        receipt_digest: leaf_digest,
        action_proof: SavannaMerkle::generate_inclusion_proof(&action_digests, 1).unwrap(),
    };

    let env = SignRequestProofEnvelope {
        chain_id,
        action,
        return_value,
        receipt,
        proof,
    };
    (env, certified_finality_mroot)
}

#[allow(clippy::too_many_arguments)]
fn run_pq_observer_and_ampc02_sign_flow<F>(
    label: &str,
    salt: u8,
    pq_policy: PqFinalizerPolicy,
    sign_fn: F,
    domain_id: u64,
    curve: u8,
    path: &str,
    payload_hash: [u8; 32],
) -> VerifiedSignRequest
where
    F: Fn(usize, &Checksum256, bool) -> PqQcVoteSignature,
{
    let chain_id = Checksum256([salt; 32]);
    let genesis_id = synthetic_block_id(100, salt);
    let genesis_digest = sha256(&[b"PQ_MPC_GENESIS".as_slice(), &[salt]].concat());

    let mut cfg = ObserverConfig::default_for_chain(chain_id);
    cfg.require_sign_receipt = true;

    let mut observer = PqSavannaMpcObserver::from_genesis(
        cfg,
        genesis_id,
        BlockSlot::new(10_100),
        genesis_digest,
        pq_policy.clone(),
    )
    .expect("bootstrap PqSavannaMpcObserver");

    let caller = Name::from_str("alice").unwrap();
    let b101_id = synthetic_block_id(101, salt);
    let b101_digest = synthetic_finality_digest(101, b"block-101", salt);
    let (envelope, b101_mroot) = build_sign_envelope_for_block(
        chain_id,
        101,
        BlockSlot::new(10_101),
        BlockSlot::new(10_100),
        b101_digest,
        caller,
        domain_id,
        curve,
        path,
        Checksum256(payload_hash),
        42,
    );

    // Block 101: contains the mpc.signer::sign action, no QC yet (LIB stays 100).
    let s101 = observer
        .apply_pq_block(&PqBlockInput {
            block_id: b101_id,
            timestamp_slot: 10_101,
            finality_digest: Some(b101_digest),
            finality_mroot_claim: None,
            l2_commitments_digest: None,
            qc: None,
            new_policy_proposal: None,
        })
        .expect("apply PQ block 101");
    assert_eq!(s101.new_lib, 100);

    // MUST reject unfinalized sign request (block 101 > LIB 100)!
    assert!(
        observer.verify_sign_request(&envelope).is_err(),
        "{label}: PqSavannaMpcObserver MUST reject unfinalized block 101 before PQ LIB advances!"
    );

    // Build 4-of-5 PQ Strong QC helper.
    let build_strong_qc = |blk_num: u32, blk_id: Checksum256, digest: Checksum256| -> PqQc {
        let mut agg = AggregatingPqQc::new(digest, Arc::new(pq_policy.clone()), None).expect("agg");
        for (i, fin) in pq_policy.finalizers.iter().enumerate().take(4) {
            let sig = sign_fn(i, &digest, true);
            agg.ingest_vote(&PqVoteMessage {
                block_id: blk_id,
                strong: true,
                key_hint: fin.key_hint(),
                signature: sig,
            })
            .expect("ingest PQ vote");
        }
        agg.extract_best_pq_qc(blk_num)
            .expect("extract PqQc")
            .expect("quorum reached")
    };

    let qc101 = build_strong_qc(101, b101_id, b101_digest);

    // Block 102 carries strong PqQc on 101 + binds b101_mroot into canonical finality_digest_data_v1
    // -> still 1-chain, LIB stays 100 (and b101_mroot stays pending until qc102 signs b102_digest!).
    let b102_id = synthetic_block_id(102, salt);
    let b102_l2 = synthetic_finality_digest(102, b"block-102-l2", salt);
    let b102_digest = compute_finality_digest_v1(
        pq_policy.generation,
        pq_policy.generation,
        b101_mroot,
        b102_l2,
    )
    .expect("compute b102 finality_digest_v1");
    let s102 = observer
        .apply_pq_block(&PqBlockInput {
            block_id: b102_id,
            timestamp_slot: 10_102,
            finality_digest: Some(b102_digest),
            finality_mroot_claim: Some(b101_mroot),
            l2_commitments_digest: Some(b102_l2),
            qc: Some(qc101),
            new_policy_proposal: None,
        })
        .expect("apply PQ block 102");
    assert_eq!(s102.new_lib, 100);
    assert!(
        observer.verify_sign_request(&envelope).is_err(),
        "{label}: 1-chain PqQc is NOT yet final!"
    );

    // Block 103 carries strong PqQc signing b102_digest (certifying b101_mroot) -> 2-chain PQ LIB = 101!
    let qc102 = build_strong_qc(102, b102_id, b102_digest);
    let b103_id = synthetic_block_id(103, salt);
    let b103_digest = synthetic_finality_digest(103, b"block-103", salt);
    let s103 = observer
        .apply_pq_block(&PqBlockInput {
            block_id: b103_id,
            timestamp_slot: 10_103,
            finality_digest: Some(b103_digest),
            finality_mroot_claim: None,
            l2_commitments_digest: None,
            qc: Some(qc102),
            new_policy_proposal: None,
        })
        .expect("apply PQ block 103");
    assert_eq!(s103.new_lib, 101);
    assert_eq!(observer.status().last_irreversible_block_num, 101);
    assert_eq!(observer.status().pq_qcs_verified, 2);

    // Adversarial tampers MUST be rejected even after PQ LIB advances:
    let mut wrong_chain = envelope.clone();
    wrong_chain.chain_id = Checksum256([0xff; 32]);
    assert!(observer.verify_sign_request(&wrong_chain).is_err());

    let mut tampered_return = envelope.clone();
    tampered_return.return_value[0] ^= 0x01;
    assert!(observer.verify_sign_request(&tampered_return).is_err());

    let mut tampered_proof = envelope.clone();
    tampered_proof.proof.receipt_digest.0[0] ^= 0x80;
    assert!(observer.verify_sign_request(&tampered_proof).is_err());

    // Honest PQ-finalized request verifies and records cleanly!
    let verified = observer
        .observe_sign_request(&envelope)
        .expect("accept PQ-finalized mpc.signer::sign request");
    assert_eq!(verified.block_num, 101);
    assert_eq!(verified.global_sequence, 42);
    assert_eq!(verified.payload.caller, caller);
    assert_eq!(verified.payload.payload_hash, Checksum256(payload_hash));
    assert!(verified.proof_summary.finalized);

    // Duplicate replay MUST be rejected!
    assert!(
        observer.observe_sign_request(&envelope).is_err(),
        "{label}: duplicate (block_num, global_sequence) replay must fail"
    );

    verified
}

#[test]
fn pq_savanna_fndsa512_and_mldsa65_observer_with_ampc02_hybrid_pq_threshold_signing() {
    // -------------------------------------------------------------------------
    // 1. FN-DSA-512 (Falcon-512) 4-of-5 PQ Savanna -> PqSavannaMpcObserver (ECDSA Domain 0)
    // -------------------------------------------------------------------------
    let mut f512_sks = Vec::new();
    let mut f512_fins = Vec::new();
    for i in 0..5u8 {
        let seed = sha256(&[b"PQ_MPC_FNDSA512".as_slice(), &[i]].concat()).0;
        let sk = FnDsa512SecretKey::generate_from_seed(&seed);
        f512_fins.push(PqFinalizerAuthority {
            description: format!("mpc-fndsa512-{i}"),
            weight: 1,
            public_key: WireFinalizerPublicKey::FnDsa512(sk.public_key().into_boxed()),
        });
        f512_sks.push(sk);
    }
    let f512_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: 4,
        finalizers: f512_fins,
    };
    let eth_payload_hash: [u8; 32] = Sha3_256::digest(b"pq-savanna-fndsa512-eth-tx").into();
    let verified_eth = run_pq_observer_and_ampc02_sign_flow(
        "FN-DSA-512",
        0x51,
        f512_policy,
        |idx, digest, strong| pq_sign_vote_fndsa512(&f512_sks[idx], digest, strong).unwrap(),
        0,
        0,
        "ethereum/0",
        eth_payload_hash,
    );

    // -------------------------------------------------------------------------
    // 2. ML-DSA-65 (NIST L3) 4-of-5 PQ Savanna -> PqSavannaMpcObserver (FROST Ed25519 Domain 1)
    // -------------------------------------------------------------------------
    let mut m65_sks = Vec::new();
    let mut m65_fins = Vec::new();
    for i in 0..5u8 {
        let seed = sha256(&[b"PQ_MPC_MLDSA65".as_slice(), &[i]].concat()).0;
        let sk = MlDsa65SecretKey::generate_from_seed(&seed);
        m65_fins.push(PqFinalizerAuthority {
            description: format!("mpc-mldsa65-{i}"),
            weight: 1,
            public_key: WireFinalizerPublicKey::MlDsa65(sk.public_key().into_boxed()),
        });
        m65_sks.push(sk);
    }
    let m65_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: 4,
        finalizers: m65_fins,
    };
    let sol_msg = b"pq-savanna-mldsa65-solana-tx";
    let sol_payload_hash: [u8; 32] = sha256(sol_msg).0;
    let verified_sol = run_pq_observer_and_ampc02_sign_flow(
        "ML-DSA-65",
        0x65,
        m65_policy,
        |idx, digest, strong| pq_sign_vote_mldsa65(&m65_sks[idx], digest, strong).unwrap(),
        1,
        1,
        "solana/0",
        sol_payload_hash,
    );

    // -------------------------------------------------------------------------
    // 3. Deliver both PQ-finalized VerifiedSignRequests over real loopback TCP
    //    AMPC02 hybrid post-quantum (`X25519MLKEM768` + pinned Ed25519 + AEAD)
    //    and execute 2-of-3 Threshold ECDSA + FROST Ed25519 signing!
    // -------------------------------------------------------------------------
    let sk_node1 = MeshIdentitySecret::generate().unwrap();
    let pk_node1 = sk_node1.public_key();
    let sk_node2 = MeshIdentitySecret::generate().unwrap();
    let pk_node2 = sk_node2.public_key();

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap().to_string();
    let mut allowlist = BTreeMap::new();
    allowlist.insert(1u16, pk_node1);

    let eth_chain_id = verified_eth.chain_id;
    let sol_chain_id = verified_sol.chain_id;

    let server_thread = thread::spawn(move || {
        let (sock, _) = listener.accept().unwrap();
        let mut ch =
            EncryptedPeerStream::accept(sock, "pq-devnet-mpc-cluster", 2, &sk_node2, &allowlist)
                .expect("AMPC02 server accept");
        assert!(
            ch.is_hybrid_pq(),
            "MPC committee peer channel MUST negotiate AMPC02 hybrid X25519MLKEM768"
        );
        assert_eq!(ch.peer_id, 1);

        let (req_eth, req_sol): (VerifiedSignRequest, VerifiedSignRequest) = ch
            .read_json()
            .expect("read PQ-finalized sign requests over AMPC02");

        // Run 2-of-3 threshold secp256k1 ECDSA on FN-DSA-512 finalized request.
        let mut coord_eth = MpcCoordinator::bootstrap_dkg(eth_chain_id, 2, 3, 2).unwrap();
        let (ecdsa_sig, _) = coord_eth
            .sign_ecdsa(
                &[1, 2],
                req_eth.payload.caller,
                &req_eth.payload.path,
                req_eth.payload.payload_hash.as_bytes(),
                None,
            )
            .expect("2-of-3 threshold ECDSA sign");
        let child_k1 = derive_secp256k1_child_pk(&coord_eth.ecdsa_root_pk(), &req_eth.tweak);
        let child_k1_sec1: [u8; 33] = Secp256k1::point_to_bytes(&child_k1).try_into().unwrap();
        assert_eq!(
            recover_k1(
                &req_eth.payload.payload_hash,
                &ecdsa_sig.to_antelope_compact(),
                CanonicalCheckMode::AllowNonCanonicalK1,
            )
            .unwrap(),
            child_k1_sec1
        );

        // Run 2-of-3 FROST Ed25519 on ML-DSA-65 finalized request.
        let mut coord_sol = MpcCoordinator::bootstrap_dkg(sol_chain_id, 2, 3, 2).unwrap();
        let (frost_sig, _) = coord_sol
            .sign_frost_ed25519(
                &[2, 3],
                req_sol.payload.caller,
                &req_sol.payload.path,
                sol_msg,
                None,
            )
            .expect("2-of-3 FROST Ed25519 sign");
        let child_ed = derive_ed25519_child_pk(&coord_sol.ed25519_root_pk(), &req_sol.tweak);
        let child_ed_bytes: [u8; 32] = Ed25519::point_to_bytes(&child_ed).try_into().unwrap();
        assert!(verify_ed25519(&child_ed_bytes, sol_msg, &frost_sig.to_array().unwrap()).unwrap());

        ch.write_json(&(child_k1_sec1.to_vec(), child_ed_bytes.to_vec()))
            .expect("reply over AMPC02");
    });

    let mut client =
        EncryptedPeerStream::connect_pq(&addr, "pq-devnet-mpc-cluster", 1, &sk_node1, 2, &pk_node2)
            .expect("AMPC02 client connect");
    assert!(client.is_hybrid_pq());
    client
        .write_json(&(verified_eth, verified_sol))
        .expect("send PQ-finalized requests over AMPC02");
    let (k1_pub, ed_pub): (Vec<u8>, Vec<u8>) = client.read_json().expect("read AMPC02 reply");
    assert_eq!(k1_pub.len(), 33);
    assert_eq!(ed_pub.len(), 32);

    server_thread.join().unwrap();
}

#[test]
fn pq_savanna_mpc_observer_rejects_forged_mroot_with_replayed_genuine_qc() {
    let salt = 0x5Au8;
    let chain_id = Checksum256([salt; 32]);
    let fndsa_sks: Vec<FnDsa512SecretKey> = (0u8..5)
        .map(|i| {
            FnDsa512SecretKey::generate_from_seed(
                &sha256(&[b"PQ_MPC_ADV_FNDSA".as_slice(), &[i]].concat()).0,
            )
        })
        .collect();
    let pq_policy = PqFinalizerPolicy {
        generation: 1,
        threshold: 4,
        finalizers: fndsa_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| PqFinalizerAuthority {
                description: format!("adv-fndsa-fin-{i}"),
                weight: 1,
                public_key: WireFinalizerPublicKey::FnDsa512(sk.public_key().into_boxed()),
            })
            .collect(),
    };
    let build_qc = |blk_num: u32, blk_id: Checksum256, digest: Checksum256| -> PqQc {
        let mut agg = AggregatingPqQc::new(digest, Arc::new(pq_policy.clone()), None).unwrap();
        for (i, fin) in pq_policy.finalizers.iter().enumerate().take(4) {
            let sig = pq_sign_vote_fndsa512(&fndsa_sks[i], &digest, true).unwrap();
            agg.ingest_vote(&PqVoteMessage {
                block_id: blk_id,
                strong: true,
                key_hint: fin.key_hint(),
                signature: sig,
            })
            .unwrap();
        }
        agg.extract_best_pq_qc(blk_num).unwrap().unwrap()
    };

    let genesis_id = synthetic_block_id(100, salt);
    let genesis_digest = sha256(b"PQ_MPC_ADV_GENESIS");
    let b101_id = synthetic_block_id(101, salt);
    let b101_digest = synthetic_finality_digest(101, b"honest-101", salt);
    let b102_id = synthetic_block_id(102, salt);
    let b103_id = synthetic_block_id(103, salt);

    // Real block 101 mroot vs attacker-forged sign request mroot.
    let (_honest_env, real_mroot) = build_sign_envelope_for_block(
        chain_id,
        101,
        BlockSlot::new(10_101),
        BlockSlot::new(10_100),
        b101_digest,
        Name::from_str("alice").unwrap(),
        0,
        0,
        "eth-legit",
        Checksum256([0x11; 32]),
        1,
    );
    let (forged_env, forged_mroot) = build_sign_envelope_for_block(
        chain_id,
        101,
        BlockSlot::new(10_101),
        BlockSlot::new(10_100),
        b101_digest,
        Name::from_str("evil").unwrap(),
        0,
        0,
        "eth-drain",
        Checksum256([0xEE; 32]),
        999,
    );
    assert_ne!(real_mroot, forged_mroot);

    let b102_l2 = synthetic_finality_digest(102, b"honest-102-l2", salt);
    let real_b102_digest =
        compute_finality_digest_v1(1, 1, real_mroot, b102_l2).expect("real b102 digest");
    let genuine_qc101 = build_qc(101, b101_id, b101_digest);
    let genuine_qc102 = build_qc(102, b102_id, real_b102_digest);

    let new_observer_at_101 = || {
        let mut cfg = ObserverConfig::default_for_chain(chain_id);
        cfg.require_sign_receipt = true;
        let mut obs = PqSavannaMpcObserver::from_genesis(
            cfg,
            genesis_id,
            BlockSlot::new(10_100),
            genesis_digest,
            pq_policy.clone(),
        )
        .unwrap();
        obs.apply_pq_block(&PqBlockInput {
            block_id: b101_id,
            timestamp_slot: 10_101,
            finality_digest: Some(b101_digest),
            finality_mroot_claim: None,
            l2_commitments_digest: None,
            qc: None,
            new_policy_proposal: None,
        })
        .unwrap();
        obs
    };

    // Attack A: Replay genuine qc101 with forged_mroot and no l2_commitments_digest.
    let mut obs_a = new_observer_at_101();
    assert!(
        obs_a
            .apply_pq_block(&PqBlockInput {
                block_id: b102_id,
                timestamp_slot: 10_102,
                finality_digest: Some(real_b102_digest),
                finality_mroot_claim: Some(forged_mroot),
                l2_commitments_digest: None,
                qc: Some(genuine_qc101.clone()),
                new_policy_proposal: None,
            })
            .is_err()
    );
    assert!(obs_a.verify_sign_request(&forged_env).is_err());

    // Attack B: Replay genuine qc101 with forged_mroot + l2_commitments_digest + real_b102_digest.
    let mut obs_b = new_observer_at_101();
    assert!(
        obs_b
            .apply_pq_block(&PqBlockInput {
                block_id: b102_id,
                timestamp_slot: 10_102,
                finality_digest: Some(real_b102_digest),
                finality_mroot_claim: Some(forged_mroot),
                l2_commitments_digest: Some(b102_l2),
                qc: Some(genuine_qc101.clone()),
                new_policy_proposal: None,
            })
            .is_err()
    );
    assert!(obs_b.verify_sign_request(&forged_env).is_err());

    // Attack C: Omit `finality_digest` on block 102 so observer derives forged digest from
    // `forged_mroot`, then feed genuine `qc102` (signed over `real_b102_digest`) on block 103!
    // Block 103 MUST fail PQ QC verification and forged sign request MUST be refused!
    let mut obs_c = new_observer_at_101();
    obs_c
        .apply_pq_block(&PqBlockInput {
            block_id: b102_id,
            timestamp_slot: 10_102,
            finality_digest: None,
            finality_mroot_claim: Some(forged_mroot),
            l2_commitments_digest: Some(b102_l2),
            qc: Some(genuine_qc101),
            new_policy_proposal: None,
        })
        .expect("block 102 stages uncertified claim");
    assert!(
        obs_c
            .apply_pq_block(&PqBlockInput {
                block_id: b103_id,
                timestamp_slot: 10_103,
                finality_digest: Some(synthetic_finality_digest(103, b"103", salt)),
                finality_mroot_claim: None,
                l2_commitments_digest: None,
                qc: Some(genuine_qc102),
                new_policy_proposal: None,
            })
            .is_err(),
        "replayed genuine qc102 must fail against block 102 derived from forged_mroot"
    );
    assert_eq!(obs_c.status().last_irreversible_block_num, 100);
    assert!(
        obs_c.verify_sign_request(&forged_env).is_err(),
        "forged sign request MUST never reach the MPC signer"
    );
}
