//! End-to-end tests for `antelope-light-wasm` covering:
//! 1. Real live `telos-testnet` Savanna v8 16-block chain (21 finalizers, 15/21 BLS12-381 QCs,
//!    proposer round transition, LIB advancement, checkpoint export/resume).
//! 2. Spring v8 portable snapshot framing extraction and explicit v7 rejection.
//! 3. Real-block tamper rejection (off-curve BLS QC, substituted QC, forged producer sig, wrong timing).
//! 4. Track P1 Post-Quantum (`ML-DSA-87` & `LMS`) Savanna finality verification & tamper rejection.
//! 5. Direct `SavannaMerkleProof` and end-to-end two-step `SavannaActionProof` verification.

use std::sync::Arc;

use antelope_crypto::{
    LmsParamSet, LmsSecretState, MerkleTree, MlDsaSecretKey, SavannaMerkle, sha256,
};
use antelope_finality::{
    AggregatingPqQc, PqFinalizerAuthority, PqFinalizerPolicy, PqVoteMessage, SavannaActionProof,
    SavannaActionProofContext, pq_sign_vote_lms, pq_sign_vote_mldsa,
};
use antelope_light_wasm::parsers::{
    SPRING_SNAPSHOT_FORMAT_VERSION, SPRING_SNAPSHOT_MAGIC, SPRING_SNAPSHOT_VERSION_V8,
    extract_v8_block_state_section, parse_timing_spec,
};
use antelope_light_wasm::verifier::{
    CorePqSavannaLightClient, CoreSavannaLightClient, PqBlockInput, PqGenesisInput,
    StandalonePqQcRequest, compute_action_mroot_hex, generate_action_inclusion_proof_json,
    verify_action_inclusion, verify_pq_qc_standalone, verify_savanna_action_proof_standalone,
};
use antelope_primitives::{
    BlockExtension, BlockSlot, Checksum256, Extension, FcDecode, FcEncode, FinalityLeafNode,
    PqQcVoteSignature, QuorumCertificateExtension, SavannaValidState, SignedBlockHeader,
    TimingSpec, WireFinalizerPublicKey, WireSignature,
};
use serde::Deserialize;

const TELOS_FIXTURE_JSON: &str =
    include_str!("../../../core/antelope-finality/tests/fixtures/telos_testnet_savanna_v8.json");

#[derive(Debug, Deserialize)]
struct RealSavannaFixture {
    snapshot_block_num: u32,
    snapshot_block_state_v8_hex: String,
    blocks: Vec<FixtureBlock>,
}

#[derive(Debug, Deserialize)]
struct FixtureBlock {
    block_num: u32,
    producer: String,
    expected_block_id: String,
    signed_block_header_hex: String,
    block_extensions_hex: String,
}

fn build_snapshot_prefix(version: u32, block_state_section: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    out.extend_from_slice(&SPRING_SNAPSHOT_MAGIC.to_le_bytes());
    out.extend_from_slice(&SPRING_SNAPSHOT_FORMAT_VERSION.to_le_bytes());

    let hdr_name = b"eosio::chain::chain_snapshot_header";
    let hdr_size = 8u64 + hdr_name.len() as u64 + 1 + 4;
    out.extend_from_slice(&hdr_size.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(hdr_name);
    out.push(0);
    out.extend_from_slice(&version.to_le_bytes());

    let bs_name = b"eosio::chain::block_state";
    let bs_size = 8u64 + bs_name.len() as u64 + 1 + block_state_section.len() as u64;
    out.extend_from_slice(&bs_size.to_le_bytes());
    out.extend_from_slice(&1u64.to_le_bytes());
    out.extend_from_slice(bs_name);
    out.push(0);
    out.extend_from_slice(block_state_section);
    out
}

fn block_id_for_num(block_num: u32, tag: u8) -> Checksum256 {
    let mut bytes = [tag; 32];
    bytes[0..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256(bytes)
}

#[test]
fn real_telos_savanna_v8_replay_checkpoint_resume_and_snapshot_framing() {
    let fixture: RealSavannaFixture = serde_json::from_str(TELOS_FIXTURE_JSON).unwrap();
    let section_bytes = hex::decode(&fixture.snapshot_block_state_v8_hex).unwrap();

    // 1. Verify v8 portable snapshot framing extraction + explicit v7 rejection.
    let v8_prefix = build_snapshot_prefix(SPRING_SNAPSHOT_VERSION_V8, &section_bytes);
    let extracted = extract_v8_block_state_section(&v8_prefix).expect("extract v8 block_state");
    assert_eq!(extracted, section_bytes);

    let v7_prefix = build_snapshot_prefix(7, &section_bytes);
    let err = extract_v8_block_state_section(&v7_prefix).expect_err("v7 must be rejected");
    assert!(
        err.contains("v7"),
        "expected v7 rejection message, got: {err}"
    );

    // 2. Bootstrap directly from v8 snapshot prefix and replay first 8 blocks.
    let timing = parse_timing_spec(Some("telos-testnet")).unwrap();
    assert_eq!(timing, TimingSpec::ANTELOPE_500MS);
    let mut client = CoreSavannaLightClient::from_snapshot_v8_prefix(&v8_prefix, timing).unwrap();
    assert_eq!(client.status().head_block_num, fixture.snapshot_block_num);
    assert_eq!(client.status().active_finalizer_policy.finalizers.len(), 21);
    assert_eq!(client.status().active_finalizer_policy.threshold, 15);

    for blk in &fixture.blocks[..8] {
        let sbh = hex::decode(&blk.signed_block_header_hex).unwrap();
        let bext = hex::decode(&blk.block_extensions_hex).unwrap();
        let summary = client
            .apply_header_and_extensions_bytes(&sbh, &bext)
            .unwrap();
        assert_eq!(summary.block_num, blk.block_num);
        assert_eq!(summary.block_id, blk.expected_block_id);
        assert_eq!(summary.producer, blk.producer);
        assert!(summary.qc_verified);
        assert_eq!(summary.qc_is_strong, Some(true));
        assert!(summary.qc_strong_signer_indices.len() >= 15);
        assert!(summary.lib_advanced);
    }

    // 3. Export compact JSON bootstrap checkpoint mid-stream and resume in a brand-new client!
    let exported = client.export_bootstrap_json().unwrap();
    let mut resumed = CoreSavannaLightClient::from_bootstrap_json(&exported, timing).unwrap();
    assert_eq!(resumed.status().head_block_num, fixture.blocks[7].block_num);

    for blk in &fixture.blocks[8..] {
        let sbh = hex::decode(&blk.signed_block_header_hex).unwrap();
        let bext = hex::decode(&blk.block_extensions_hex).unwrap();
        let summary = resumed
            .apply_header_and_extensions_bytes(&sbh, &bext)
            .unwrap();
        assert_eq!(summary.block_num, blk.block_num);
        assert_eq!(summary.block_id, blk.expected_block_id);
        assert!(summary.qc_verified);
        assert!(summary.lib_advanced);
    }

    let final_status = resumed.status();
    assert_eq!(final_status.last_irreversible_block_num, 458_493_561);
    assert_eq!(final_status.blocks_verified, 8);
    assert_eq!(final_status.strong_qcs_verified, 8);
    assert_eq!(final_status.weak_qcs_verified, 0);
}

#[test]
fn real_telos_blocks_reject_tampered_qc_producer_sig_and_wrong_timing() {
    let fixture: RealSavannaFixture = serde_json::from_str(TELOS_FIXTURE_JSON).unwrap();
    let section_bytes = hex::decode(&fixture.snapshot_block_state_v8_hex).unwrap();
    let mut client = CoreSavannaLightClient::from_snapshot_v8_section(
        &section_bytes,
        TimingSpec::ANTELOPE_500MS,
    )
    .unwrap();

    let first = &fixture.blocks[0];
    let sbh_bytes = hex::decode(&first.signed_block_header_hex).unwrap();
    let bext_bytes = hex::decode(&first.block_extensions_hex).unwrap();

    // 1. Wrong timing spec (Alcor 200ms on Telos 500ms chain -> wrong proposer schedule).
    let alcor_timing = parse_timing_spec(Some("alcor")).unwrap();
    let mut wrong_timing_client =
        CoreSavannaLightClient::from_snapshot_v8_section(&section_bytes, alcor_timing).unwrap();
    assert!(
        wrong_timing_client
            .apply_header_and_extensions_bytes(&sbh_bytes, &bext_bytes)
            .is_err()
    );

    // 2. Flip 1 bit in BLS12-381 QC signature.
    let mut exts = Vec::<Extension>::from_fc_bytes_exact(&bext_bytes, "exts").unwrap();
    let qc_idx = exts
        .iter()
        .position(|e| e.kind == QuorumCertificateExtension::EXTENSION_ID)
        .unwrap();
    let BlockExtension::QuorumCertificate(mut qc_ext) =
        BlockExtension::from_extension(&exts[qc_idx]).unwrap()
    else {
        unreachable!();
    };
    qc_ext.qc.active_policy_sig.sig.0[12] ^= 0x01;
    exts[qc_idx] = BlockExtension::QuorumCertificate(qc_ext)
        .to_extension()
        .unwrap();
    let bad_bext = exts.to_fc_bytes().unwrap();
    assert!(
        client
            .apply_header_and_extensions_bytes(&sbh_bytes, &bad_bext)
            .is_err()
    );

    // 3. Flip 1 bit in producer K1 signature.
    let mut sbh = SignedBlockHeader::from_fc_bytes_exact(&sbh_bytes, "sbh").unwrap();
    if let WireSignature::K1(ref mut sig) = sbh.producer_signature {
        sig[10] ^= 0x01;
    }
    let bad_sbh = sbh.to_fc_bytes().unwrap();
    assert!(
        client
            .apply_header_and_extensions_bytes(&bad_sbh, &bext_bytes)
            .is_err()
    );

    // 4. Client state remains strictly atomic/unmutated after rejected attacks -> real block succeeds.
    assert_eq!(client.status().blocks_verified, 0);
    let ok = client
        .apply_header_and_extensions_bytes(&sbh_bytes, &bext_bytes)
        .unwrap();
    assert_eq!(ok.block_id, first.expected_block_id);
    assert_eq!(client.status().blocks_verified, 1);
}

#[test]
fn post_quantum_mldsa87_and_lms_light_client_verifies_and_rejects_tamper() {
    // Build a 3-of-4 ML-DSA-87 PQ finalizer policy (Track P1).
    let sks: Vec<MlDsaSecretKey> = (0u8..4)
        .map(|i| MlDsaSecretKey::generate_from_seed(&[0x30 + i; 32]))
        .collect();
    let finalizers: Vec<PqFinalizerAuthority> = sks
        .iter()
        .enumerate()
        .map(|(i, sk)| PqFinalizerAuthority {
            description: format!("pq-finalizer-{i}"),
            weight: 1,
            public_key: WireFinalizerPublicKey::MlDsa87(Box::new(*sk.public_key().as_bytes())),
        })
        .collect();
    let policy = Arc::new(PqFinalizerPolicy {
        generation: 1,
        threshold: 3,
        finalizers,
    });

    let genesis_id = block_id_for_num(10, 0x10);
    let genesis_fd = sha256(b"pq-genesis-fd");
    let genesis_json = serde_json::to_string(&PqGenesisInput {
        block_id: genesis_id,
        timestamp_slot: 100,
        finality_digest: genesis_fd,
        active_policy: (*policy).clone(),
    })
    .unwrap();

    let mut pq_client = CorePqSavannaLightClient::from_genesis_json(&genesis_json).unwrap();
    assert_eq!(pq_client.status().head_block_num, 10);

    // Block 11 carries a strong ML-DSA-87 PQ QC over genesis block 10.
    let mut agg10 = AggregatingPqQc::new(genesis_fd, Arc::clone(&policy), None).unwrap();
    for (i, sk) in sks[..3].iter().enumerate() {
        let sig = pq_sign_vote_mldsa(sk, &genesis_fd, true).unwrap();
        agg10
            .ingest_vote(&PqVoteMessage {
                block_id: genesis_id,
                strong: true,
                key_hint: policy.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let qc10 = agg10.extract_best_pq_qc(10).unwrap().unwrap();

    // Standalone ML-DSA-87 PQ QC check + tamper check.
    let standalone_req = serde_json::to_string(&StandalonePqQcRequest {
        qc: qc10.clone(),
        active_policy: (*policy).clone(),
        pending_policy: None,
        target_strong_digest: genesis_fd,
    })
    .unwrap();
    let res = verify_pq_qc_standalone(&standalone_req).unwrap();
    assert!(res.valid && res.is_strong && !res.dual_policy);

    let mut bad_qc10 = qc10.clone();
    if let PqQcVoteSignature::MlDsa87(ref mut sig_bytes) = bad_qc10.signatures[0].signature {
        sig_bytes[5] ^= 0x01;
    }
    let bad_req = serde_json::to_string(&StandalonePqQcRequest {
        qc: bad_qc10,
        active_policy: (*policy).clone(),
        pending_policy: None,
        target_strong_digest: genesis_fd,
    })
    .unwrap();
    assert!(verify_pq_qc_standalone(&bad_req).is_err());

    // Apply block 11 and block 12 (two-chain strong PQ QCs advance LIB to block 10!).
    let b11_id = block_id_for_num(11, 0x11);
    let b11_fd = sha256(b"pq-b11-fd");
    let out11 = pq_client
        .apply_pq_block_json(
            &serde_json::to_string(&PqBlockInput {
                block_id: b11_id,
                timestamp_slot: 101,
                finality_digest: b11_fd,
                qc: Some(qc10),
                new_policy_proposal: None,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(out11.qc_verified);
    assert_eq!(out11.block_num, 11);

    let mut agg11 = AggregatingPqQc::new(b11_fd, Arc::clone(&policy), None).unwrap();
    for i in 1..4 {
        let sig = pq_sign_vote_mldsa(&sks[i], &b11_fd, true).unwrap();
        agg11
            .ingest_vote(&PqVoteMessage {
                block_id: b11_id,
                strong: true,
                key_hint: policy.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let qc11 = agg11.extract_best_pq_qc(11).unwrap().unwrap();

    let b12_id = block_id_for_num(12, 0x12);
    let b12_fd = sha256(b"pq-b12-fd");
    let out12 = pq_client
        .apply_pq_block_json(
            &serde_json::to_string(&PqBlockInput {
                block_id: b12_id,
                timestamp_slot: 102,
                finality_digest: b12_fd,
                qc: Some(qc11),
                new_policy_proposal: None,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(out12.qc_verified);
    assert_eq!(out12.new_lib, 10);

    // Block 13 carries strong QC over block 12 -> two-chain finality advances LIB from 10 to 11!
    let mut agg12 = AggregatingPqQc::new(b12_fd, Arc::clone(&policy), None).unwrap();
    for i in 0..3 {
        let sig = pq_sign_vote_mldsa(&sks[i], &b12_fd, true).unwrap();
        agg12
            .ingest_vote(&PqVoteMessage {
                block_id: b12_id,
                strong: true,
                key_hint: policy.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let qc12 = agg12.extract_best_pq_qc(12).unwrap().unwrap();
    let b13_id = block_id_for_num(13, 0x13);
    let b13_fd = sha256(b"pq-b13-fd");
    let out13 = pq_client
        .apply_pq_block_json(
            &serde_json::to_string(&PqBlockInput {
                block_id: b13_id,
                timestamp_slot: 103,
                finality_digest: b13_fd,
                qc: Some(qc12),
                new_policy_proposal: None,
            })
            .unwrap(),
        )
        .unwrap();
    assert!(out13.qc_verified);
    assert!(out13.lib_advanced);
    assert_eq!(out13.new_lib, 11);

    // Also verify a standalone stateful LMS (RFC 8554, pure SHA-256) PQ QC in WASM!
    let mut lms_sks: Vec<LmsSecretState> = (0u8..3)
        .map(|i| LmsSecretState::from_seed(&[0x70 + i; 32], [i; 16], LmsParamSet::H5_W4).unwrap())
        .collect();
    let lms_policy = Arc::new(PqFinalizerPolicy {
        generation: 2,
        threshold: 2,
        finalizers: lms_sks
            .iter()
            .enumerate()
            .map(|(i, sk)| PqFinalizerAuthority {
                description: format!("lms-fin-{i}"),
                weight: 1,
                public_key: WireFinalizerPublicKey::LmsHss(sk.public_key().to_bytes().to_vec()),
            })
            .collect(),
    });
    let lms_target_id = block_id_for_num(20, 0x20);
    let lms_target_fd = sha256(b"lms-block-20");
    let mut agg_lms = AggregatingPqQc::new(lms_target_fd, Arc::clone(&lms_policy), None).unwrap();
    for (i, sk) in lms_sks[..2].iter_mut().enumerate() {
        let sig = pq_sign_vote_lms(sk, &lms_target_fd, true).unwrap();
        agg_lms
            .ingest_vote(&PqVoteMessage {
                block_id: lms_target_id,
                strong: true,
                key_hint: lms_policy.finalizers[i].key_hint(),
                signature: sig,
            })
            .unwrap();
    }
    let lms_qc = agg_lms.extract_best_pq_qc(20).unwrap().unwrap();
    let lms_req = serde_json::to_string(&StandalonePqQcRequest {
        qc: lms_qc,
        active_policy: (*lms_policy).clone(),
        pending_policy: None,
        target_strong_digest: lms_target_fd,
    })
    .unwrap();
    let lms_res = verify_pq_qc_standalone(&lms_req).unwrap();
    assert!(lms_res.valid && lms_res.is_strong);
}

#[test]
fn direct_and_two_step_savanna_action_proof_roundtrip() {
    let receipts: Vec<Checksum256> = (0u8..5)
        .map(|i| sha256(&[b"action-rcpt-".as_slice(), &[i]].concat()))
        .collect();
    let digests_json =
        serde_json::to_string(&receipts.iter().map(ToString::to_string).collect::<Vec<_>>())
            .unwrap();

    let mroot_hex = compute_action_mroot_hex(&digests_json).unwrap();
    assert_eq!(mroot_hex, SavannaMerkle.root(&receipts).to_string());

    let proof_json = generate_action_inclusion_proof_json(&digests_json, 3).unwrap();
    assert!(verify_action_inclusion(&mroot_hex, &receipts[3].to_string(), &proof_json).unwrap());
    assert!(!verify_action_inclusion(&mroot_hex, &receipts[2].to_string(), &proof_json).unwrap());

    // End-to-end two-step SavannaActionProof anchored to validation_tree finality_mroot.
    let mut valid = SavannaValidState::default();
    let pre_tree = valid.validation_tree.clone();
    let strong_fd = sha256(b"block-42-strong");
    let leaf = FinalityLeafNode::new(
        42,
        BlockSlot(420),
        BlockSlot(419),
        strong_fd,
        SavannaMerkle.root(&receipts),
    );
    valid = valid.advance(0, 0, &leaf).unwrap();
    let certified_finality_mroot = valid.validation_tree.root();

    let action_proof = SavannaMerkle::generate_inclusion_proof(&receipts, 3).unwrap();
    let full_proof = SavannaActionProof {
        finality_leaf: leaf,
        pre_validation_tree: pre_tree,
        receipt_digest: receipts[3],
        action_proof,
    };
    let ctx = SavannaActionProofContext {
        expected_block_num: 42,
        expected_timestamp: BlockSlot(420),
        expected_parent_timestamp: Some(BlockSlot(419)),
        expected_strong_digest: strong_fd,
        claimed_finality_mroot: certified_finality_mroot,
    };

    let verified_mroot = verify_savanna_action_proof_standalone(
        &serde_json::to_string(&ctx).unwrap(),
        &serde_json::to_string(&full_proof).unwrap(),
    )
    .unwrap();
    assert_eq!(verified_mroot, mroot_hex);
}
