//! Offline acceptance vector from the Alcor testnet.
//!
//! Genesis key and 2026-11-23T22:23:51.000Z timestamp come from
//! <https://github.com/alcorexchange/alcor-chain/blob/f2675da7d5742e1c280094934b0ec88ace067eb9/testnet/genesis.json>.
//! Its FC-packed genesis state hashes to CHAIN_ID. The fixture concatenates FC-encoded signed blocks 1–33 from
//! <https://api.acc.alcor.exchange/v1/chain/get_block>. Receipts retain the packed transaction
//! bytes and compression flags. Each JSON `new_protocol_features` field maps to header extension 0.
//! IDs for blocks 2–33 come from the independent batch index at
//! <https://history.acc.alcor.exchange/v2/history/get_blocks?sort=asc&limit=32>.
//! Block 1's ID is the previous ID reported for block 2.

use antelope_chain::{
    FeatureSet,
    legacy_dpos::{LegacyDposState, LegacyExecutionContext},
};
use antelope_crypto::parse_ecdsa_public_key_str;
use antelope_primitives::{
    BlockSlot, Checksum256, FcDecode, FcReader, SignedBlock, TimingSpec, TransactionReceiptTrx,
    TransactionStatus,
};

const CHAIN_ID: &str = "a23b0ec475262075fa3b99a38614e243c00275f777fce93e2d70a4f8d367e3fb";
const GENESIS_KEY: &str = "EOS7o4Tp2bgYndjcqSU4TYjrv7AoCvMrJJ38QGPCrWiy6SDwaeH54";
const BLOCKS: &[u8] = include_bytes!("fixtures/alcor_legacy_blocks_1_to_33.fc");
const BLOCK_IDS: [&str; 33] = [
    "00000001bc199f3ff4b5441ff3580bc50a1cbb4dc6db6677bbab237bbad8aa24",
    "000000029b8f7ad536450cf196fa23cc27e25a03a5db7c64a600083897f37c89",
    "00000003279ee90653f5e5211ff593bd11e17f1f9c16306e44573f54f574445d",
    "00000004710253125730f5a48fb28cf5be193f791cf60f5fbb712be60eca569b",
    "000000056c1caac9077410408c4fd9c5356c30f6df894bd67a0258e1d623e0aa",
    "0000000688cad4923010d7b7c1327e442dc8a7be79bd84329adfcd704d7a94f6",
    "0000000764c9834b5ce7a5d9616d3f19ab9f94b804ff7971eba5ce6c34b2c4e3",
    "0000000878bb079352b83387a90ce5eda64b9d774092d3d76deda3eaf7aac762",
    "000000096fde4ca1a0185d26d5a03bb7d8fffd898ca5c916105ce06e3dc87418",
    "0000000ac358dcfa9007daf45ff51cfcafcc44888cad56dc4d9bc0044f4c9ec5",
    "0000000bd37294eabeddffab57ee5d229903e763414751243c0d11dbbb96f99a",
    "0000000c8b9f9bfe85e6191a1686c7487e50e255aa985c26fde29337dd440969",
    "0000000d02cdbec5e1c332026ad69488e727bb2c31d31e9a71bc75f5c206a1b5",
    "0000000e46119048b570d739521888b2a5dd25f61d237e372cf816536d78d3d3",
    "0000000fe68e0bdc277e76e0a9421affc0432494f0fbc86205364be8434e4579",
    "000000101a63da98f8ce547757350441d389e1c226c0d6e83530921cbe8f1055",
    "00000011bc99a414bd6b30721de67d8e39aac910d8de8de4aa1d9e2508a1adc4",
    "00000012f061f0a139f9d7f4e662f7481d33a128297104a580a84ff565a4b317",
    "00000013f242319a49160dfc5759ea6913f19a433251a063872e67b1ad590c1c",
    "00000014078688aef910628a582468a4466c66f0a3fdebef2277cde723a6fc82",
    "00000015b5f4497db79fef274ec990bf187945cd48ca85e46b820ee1b9badd4b",
    "00000016ee446b536fff6dbee07a23e064cdb48fd08ca54ad71747e24b42bfd7",
    "000000179206a4b364c138b1e51295d7a3286b686718b4b2c7b55d358b36cf66",
    "000000188d5fb857da9fcf4248ce55bc09ff23a64b22fa0a05fbce31ac8cd080",
    "00000019a0af766513a3624f30e9db3e2c71bf2aee7cdf25888d97a84c0207a5",
    "0000001a635fc240f7183b2a8be0c1f3f5e3b7a79a9a187cd23974460ed011b8",
    "0000001b71a9b127028a598dd7cd72daf0f1b1d1fb58b9c31b8ee42a5739ca4f",
    "0000001cbe3bd748ac7b9d23c81b92ba2435a0bd017628b121e1e6b2bdbac449",
    "0000001d4e843bdf5ec495d2a63f5b37e399be0b731d63bc3ca38ef273dfcecb",
    "0000001e8ee6b60fa806514e96ed7586a2303dbed27bac5ae4bec2f8efd6df29",
    "0000001f60bef91808bdf0c41ebdc048a4a98b8874228f5d7386a535b89d959c",
    "0000002075ddafcede84747206537a806d8de23c68a31eea7b659af32f80d006",
    "00000021316290fa0b1ae8fed9939748186eb2d7e089628ecb41585c2fa7b2c5",
];

// Captured by executing the eosio.boot Wasm installed at block 17 (code SHA-256
// b295aa0b211e671c215469bdea1f57707849bf0b9a44d0c0a64ddb90244518eb) with the
// packed eosio::activate action data at each listed height. Each execution called
// require_auth(eosio) and preactivate_feature once. The tuple records the *executing*
// height, transaction ID, and digest observed at that intrinsic. The child consumes
// this input on the following iteration. PREACTIVATE_FEATURE at height 15 needs no prior call.
const PREACTIVATIONS: [(u32, &str, &str); 5] = [
    (
        21,
        "e03ab8638ce0d73c1bc2129f7e6cc16b7404a6ad220c1ea95c00be2eabb90bd0",
        "fce57d2331667353a0eac6b4209b67b843a7262a848af0a49a6e2fa9f6584eb4",
    ),
    (
        23,
        "6067abd36975d0607fc265982376102660105b70aa2be88b7a291fc7508403ed",
        "09e86cb0accf8d81c9e85d34bea4b925ae936626d00c984e4691186891f5bc16",
    ),
    (
        26,
        "6183116980f167bc7c3232bdc3d7b8027ce45d8a6dc7de64c70cbddd7948164d",
        "1a99a59d87e06e09ec5b028a9cbb7749b4a5ad8819004365d02dc4379a8b7241",
    ),
    (
        29,
        "dfb83bbe07366d0c217f949ab59e6e2667e2ee92703edfa970d2b582804aedd0",
        "2652f5f96006294109b3dd0bbde63693f55324af452b799ee137a81a905eed25",
    ),
    (
        32,
        "cb29121325bc93f9f859cc49e4b58f09c15dc11372b112357db08fd6274dd0c8",
        "299dcb6af692324b899b39f16d5a530a33062804e41f09dc97e9f156b4476707",
    ),
];

fn prior_execution_effects(block: &SignedBlock) -> Vec<Checksum256> {
    let Some((_, id, digest)) = PREACTIVATIONS
        .iter()
        .find(|(height, _, _)| *height == block.block_num())
    else {
        return Vec::new();
    };
    let [receipt] = block.transactions.as_slice() else {
        panic!("expected one activation transaction")
    };
    assert_eq!(receipt.header.status, TransactionStatus::Executed);
    let TransactionReceiptTrx::Packed(packed) = &receipt.trx else {
        panic!("expected a packed activation transaction")
    };
    assert_eq!(packed.id().unwrap().to_string(), *id);
    vec![digest.parse().unwrap()]
}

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
    let mut receipt_count = 0;
    let mut preactivated = Vec::new();
    for (height, expected_id) in (2..).zip(&BLOCK_IDS[1..]) {
        let block = SignedBlock::fc_decode(&mut reader).unwrap();
        if let Some(&slot) = [298_915_163, 298_915_164, 298_915_165].get((height - 2) as usize) {
            assert_eq!(block.signed_header.header.timestamp, BlockSlot(slot));
        }
        assert_eq!(
            block.compute_transaction_mroot().unwrap(),
            block.signed_header.header.transaction_mroot,
            "transaction root at block {height}"
        );
        receipt_count += block.transactions.len();
        let context = || LegacyExecutionContext {
            proposed_schedule: None,
            preactivated_features: &preactivated,
        };
        if height == 2 {
            let mut wrong_signature = block.clone();
            wrong_signature.signed_header.producer_signature =
                genesis.signed_header.producer_signature.clone();
            assert!(
                state
                    .apply_block(&wrong_signature, &features, context())
                    .is_err()
            );
        }
        state = state.apply_block(&block, &features, context()).unwrap();
        preactivated = prior_execution_effects(&block);
        assert_eq!(state.block_num(), height);
        assert_eq!(state.block_id().to_string(), *expected_id);
        assert_eq!(state.proposed_irreversible_block_num(), height);
        let expected_lib = if height == 2 { 0 } else { height - 1 };
        assert_eq!(state.last_irreversible_block_num(), expected_lib);
    }
    assert_eq!(state.block_num(), 33);
    assert_eq!(state.last_irreversible_block_num(), 32);
    assert_eq!(state.proposed_irreversible_block_num(), 33);
    assert_eq!(receipt_count, 6);
    assert_eq!(state.activated_protocol_features().len(), 6);
    assert_eq!(reader.remaining(), 0);
}
