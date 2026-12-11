//! Offline acceptance vector from the Alcor testnet.
//!
//! Genesis key and 2026-11-23T22:23:51.000Z timestamp come from
//! <https://github.com/alcorexchange/alcor-chain/blob/f2675da7d5742e1c280094934b0ec88ace067eb9/testnet/genesis.json>.
//! Its FC-packed genesis state hashes to CHAIN_ID. The fixture concatenates blocks 1–4 in FC wire
//! format, encoded from the JSON at <https://api.acc.alcor.exchange/v1/chain/get_block>.
//! The expected IDs below are the block IDs reported by the RPC.

use antelope_chain::{FeatureSet, legacy_dpos::LegacyDposState};
use antelope_crypto::parse_ecdsa_public_key_str;
use antelope_primitives::{BlockSlot, Checksum256, FcDecode, FcReader, SignedBlock, TimingSpec};

const CHAIN_ID: &str = "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb";
const GENESIS_KEY: &str = "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54";
const BLOCKS: &[u8] = include_bytes!("fixtures/alcor_legacy_blocks_1_to_4.fc");
const BLOCK_IDS: [&str; 4] = [
    "00000001bc199f3ff4b5441ff3580bc50a1cbb4dc6db6677bbab237bbad8aa24",
    "000000029b8f7ad536450cf196fa23cc27e25a03a5db7c64a600083897f37c89",
    "00000003279ee90653f5e5211ff593bd11e17f1f9c16306e44573f54f574445d",
    "00000004710253125730f5a48fb28cf5be193f791cf60f5fbb712be60eca569b",
];

#[test]
fn alcor_genesis_and_first_signed_blocks() {
    let timing = TimingSpec::ALCOR_200MS;
    let genesis_slot = timing.timestamp_ms_to_slot(1_795_472_631_000).unwrap();
    assert_eq!(genesis_slot, BlockSlot(298_915_155));

    let mut reader = FcReader::new(BLOCKS);
    let genesis = SignedBlock::fc_decode(&mut reader).unwrap();
    let chain_id: Checksum256 = CHAIN_ID.parse().unwrap();
    assert_eq!(genesis.signed_header.header.timestamp, genesis_slot);
    assert_eq!(genesis.signed_header.header.action_mroot, chain_id);
    assert_eq!(genesis.block_id().unwrap().to_string(), BLOCK_IDS[0]);
    let mut state = LegacyDposState::from_genesis(
        chain_id,
        genesis_slot,
        parse_ecdsa_public_key_str(GENESIS_KEY).unwrap(),
        timing,
    )
    .unwrap();
    assert_eq!(state.block_num(), 1);
    assert_eq!(state.block_id().to_string(), BLOCK_IDS[0]);

    let features = FeatureSet::empty();
    // Spring starts with an empty implied-irreversible producer map. The first signed block
    // (2) establishes its entry. With just eosio producing, subsequent LIBs lag one height.
    for (height, lib, slot) in [
        (2, 0, 298_915_163),
        (3, 2, 298_915_164),
        (4, 3, 298_915_165),
    ] {
        let block = SignedBlock::fc_decode(&mut reader).unwrap();
        assert_eq!(block.signed_header.header.timestamp, BlockSlot(slot));
        if height == 2 {
            let mut wrong_signature = block.clone();
            wrong_signature.signed_header.producer_signature =
                genesis.signed_header.producer_signature.clone();
            assert!(state.apply_block(&wrong_signature, &features).is_err());
        }
        state = state.apply_block(&block, &features).unwrap();
        assert_eq!(state.block_num(), height);
        assert_eq!(
            state.block_id().to_string(),
            BLOCK_IDS[(height - 1) as usize]
        );
        assert_eq!(state.proposed_irreversible_block_num(), height);
        assert_eq!(state.last_irreversible_block_num(), lib);
    }
    assert_eq!(reader.remaining(), 0);
}
