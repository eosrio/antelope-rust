//! Offline integration proof replaying real consecutive live Savanna blocks
//! (`telos-testnet` heights `458,493,548..=458,493,563`) from a real Spring v8
//! snapshot `block_state` (`458,493,547`), verifying:
//! - exact Spring v8 `block_state` snapshot decoding (`SavannaBootstrapState`),
//! - exact `BlockHeader::block_id()`, `compute_base_digest()`, and `compute_finality_digest()`,
//! - real producer ECDSA K1 signatures (`EnforceCanonical`) across a 12-block round boundary,
//! - real 21-finalizer BLS12-381 aggregate QCs (`threshold = 15/21`) via pure-Rust pairings,
//! - real Savanna two-chain LIB advancement, and
//! - tamper rejection on real producer & BLS QC signatures.

use std::collections::BTreeSet;

use antelope_finality::{FinalityError, SavannaBlockHeaderState, SavannaBootstrapState};
use antelope_primitives::{
    BlockExtension, Checksum256, Extension, FcDecode, QuorumCertificateExtension,
    SignedBlockHeader, TimingSpec, WireSignature,
};
use serde::Deserialize;

const FIXTURE_JSON: &str = include_str!("fixtures/telos_testnet_savanna_v8.json");

#[derive(Debug, Deserialize)]
struct RealSavannaFixture {
    network: String,
    snapshot_version: u32,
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

fn load_fixture() -> RealSavannaFixture {
    serde_json::from_str(FIXTURE_JSON).expect("valid savanna fixture json")
}

fn decode_hex_block(blk: &FixtureBlock) -> (SignedBlockHeader, Vec<Extension>, Checksum256) {
    let sbh_bytes = hex::decode(&blk.signed_block_header_hex).expect("sbh hex");
    let sbh = SignedBlockHeader::from_fc_bytes_exact(&sbh_bytes, "SignedBlockHeader")
        .expect("decode SignedBlockHeader");
    let bext_bytes = hex::decode(&blk.block_extensions_hex).expect("bext hex");
    let block_exts = Vec::<Extension>::from_fc_bytes_exact(&bext_bytes, "Vec<Extension>")
        .expect("decode block_extensions");
    let expected_id: Checksum256 = blk
        .expected_block_id
        .parse()
        .expect("expected block_id hex");
    (sbh, block_exts, expected_id)
}

#[test]
fn replays_real_live_savanna_chain_and_verifies_all_21_finalizer_bls_qcs() {
    let fixture = load_fixture();
    assert_eq!(fixture.network, "telos-testnet");
    assert_eq!(fixture.snapshot_version, 8);
    assert!(fixture.blocks.len() >= 12);

    let section_bytes = hex::decode(&fixture.snapshot_block_state_v8_hex).expect("section hex");
    let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&section_bytes)
        .expect("decode real Spring v8 block_state section");

    let mut state = SavannaBlockHeaderState::from_bootstrap(bootstrap)
        .expect("bootstrap SavannaBlockHeaderState");
    assert_eq!(state.block_num(), fixture.snapshot_block_num);
    assert_eq!(state.active_finalizer_policy().finalizers.len(), 21);
    assert_eq!(state.active_finalizer_policy().threshold, 15);

    let initial_lib = state.last_final_block_num();
    let mut producers_seen = BTreeSet::new();
    let mut qcs_verified = 0usize;
    let mut lib_advancements = 0usize;

    for blk in &fixture.blocks {
        let (sbh, block_exts, expected_id) = decode_hex_block(blk);
        let applied = state
            .apply_block_header(&sbh, &block_exts, &TimingSpec::ANTELOPE_500MS)
            .unwrap_or_else(|e| panic!("real block {} failed verification: {e}", blk.block_num));

        assert_eq!(applied.block_num, blk.block_num);
        assert_eq!(
            applied.block_id, expected_id,
            "block_id mismatch at real block {}",
            blk.block_num
        );
        assert_eq!(applied.state.header().producer.to_string(), blk.producer);
        producers_seen.insert(blk.producer.clone());

        if applied.qc_verified {
            qcs_verified += 1;
        }
        if applied.lib_advanced {
            lib_advancements += 1;
        }
        state = applied.state;
    }

    assert_eq!(initial_lib, 458_493_545);
    assert_eq!(qcs_verified, fixture.blocks.len());
    assert_eq!(lib_advancements, fixture.blocks.len());
    assert!(
        producers_seen.len() >= 2,
        "expected fixture to span at least 2 distinct real block producers, saw {producers_seen:?}"
    );
    assert_eq!(state.last_final_block_num(), 458_493_561);
    assert_eq!(
        state.last_final_block_num(),
        initial_lib + fixture.blocks.len() as u32
    );
}

#[test]
fn real_live_blocks_reject_tampered_bls_qc_producer_sig_and_wrong_timing() {
    let fixture = load_fixture();
    let section_bytes = hex::decode(&fixture.snapshot_block_state_v8_hex).expect("section hex");
    let bootstrap = SavannaBootstrapState::from_snapshot_v8_section_bytes(&section_bytes)
        .expect("decode real Spring v8 block_state section");
    let state = SavannaBlockHeaderState::from_bootstrap(bootstrap)
        .expect("bootstrap SavannaBlockHeaderState");

    let first = &fixture.blocks[0];
    let (sbh, block_exts, _expected_id) = decode_hex_block(first);

    // 1. Flip 1 bit in the real 192-byte BLS12-381 aggregate QC signature -> InvalidQcSignature.
    let mut tampered_exts = block_exts.clone();
    let qc_ext = tampered_exts
        .iter_mut()
        .find(|e| e.kind == QuorumCertificateExtension::EXTENSION_ID)
        .expect("real block carries QC extension");
    let BlockExtension::QuorumCertificate(mut qc_box) =
        BlockExtension::from_extension(qc_ext).expect("decode qc ext")
    else {
        unreachable!();
    };
    let qc_target_bn = qc_box.qc.block_num;
    qc_box.qc.active_policy_sig.sig.0[10] ^= 0x01;
    *qc_ext = BlockExtension::QuorumCertificate(qc_box)
        .to_extension()
        .expect("re-encode qc ext");
    assert_eq!(
        state.apply_block_header(&sbh, &tampered_exts, &TimingSpec::ANTELOPE_500MS),
        Err(FinalityError::InvalidQcSignature {
            block_num: qc_target_bn
        })
    );

    // 2. Flip 1 bit in the real K1 producer signature -> InvalidProducerSignature.
    let mut tampered_sbh = sbh.clone();
    match &mut tampered_sbh.producer_signature {
        WireSignature::K1(bytes) => bytes[32] ^= 0x01,
        WireSignature::R1(bytes) => bytes[32] ^= 0x01,
        WireSignature::WebAuthn(wa) => wa.compact_signature[32] ^= 0x01,
    }
    assert!(matches!(
        state.apply_block_header(&tampered_sbh, &block_exts, &TimingSpec::ANTELOPE_500MS),
        Err(FinalityError::InvalidProducerSignature {
            block_num,
            ..
        }) if block_num == first.block_num
    ));

    // 3. Stripping the QC extension while header declares a new qc_claim -> InvalidQcClaim.
    assert!(matches!(
        state.apply_block_header(&sbh, &[], &TimingSpec::ANTELOPE_500MS),
        Err(FinalityError::InvalidQcClaim { block_num, .. }) if block_num == first.block_num
    ));

    // 4. Applying Alcor's 30-block-round TimingSpec to a 12-block-round Telos block -> WrongProducer.
    assert!(matches!(
        state.apply_block_header(&sbh, &block_exts, &TimingSpec::ALCOR_200MS),
        Err(FinalityError::WrongProducer { .. })
    ));
}
