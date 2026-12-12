use super::*;
use antelope_crypto::{LegacyMerkle, MerkleTree, PrivateKey, sha256, sha256_pair};
use antelope_primitives::{
    AdditionalBlockSignaturesExtension, BlockExtension, BlockSigningAuthority,
    BlockSigningAuthorityV0, FcEncode, HeaderExtension, KeyWeight, ProducerScheduleChangeExtension,
    ProtocolFeatureActivation, SignedBlockHeader,
};

fn signed_block(
    header: BlockHeader,
    history: &[Checksum256],
    pending: Checksum256,
    signers: &[&PrivateKey],
) -> SignedBlock {
    // Full-tree implementation independent of the incremental frontier in the verifier.
    let root = LegacyMerkle.root(history);
    let digest = sha256_pair(&sha256_pair(&header.digest().unwrap(), &root), &pending);
    let producer_signature = signers[0].sign_digest(&digest).unwrap();
    let mut block_extensions = Vec::new();
    if signers.len() > 1 {
        let signatures = signers[1..]
            .iter()
            .map(|key| key.sign_digest(&digest).unwrap())
            .collect();
        block_extensions.push(
            BlockExtension::AdditionalBlockSignatures(AdditionalBlockSignaturesExtension {
                signatures,
            })
            .to_extension()
            .unwrap(),
        );
    }
    SignedBlock {
        signed_header: SignedBlockHeader {
            header,
            producer_signature,
        },
        transactions: vec![],
        block_extensions,
    }
}

fn single_key_schedule(version: u32, producers: &[(Name, &PrivateKey)]) -> LegacyProducerSchedule {
    LegacyProducerSchedule {
        version,
        producers: producers
            .iter()
            .map(|(name, key)| LegacyProducerKey {
                producer_name: *name,
                block_signing_key: key.public_key(),
            })
            .collect(),
    }
}

#[test]
fn signed_replay_rotates_schedules_only_after_irreversibility() {
    let genesis = PrivateKey::from_k1_bytes([1; 32]).unwrap();
    let a = PrivateKey::from_k1_bytes([2; 32]).unwrap();
    let b = PrivateKey::from_k1_bytes([3; 32]).unwrap();
    let c = PrivateKey::from_r1_bytes([4; 32]).unwrap();
    let second_key = PrivateKey::from_r1_bytes([5; 32]).unwrap();
    let names: [Name; 3] = ["alice", "bob", "carol"].map(|s| s.parse().unwrap());
    let keys = [&a, &b, &c];
    let initial = single_key_schedule(0, &[(EOSIO_ACCOUNT, &genesis)]);
    let legacy = single_key_schedule(1, &[(names[0], &a), (names[1], &b), (names[2], &c)]);
    let weighted = ProducerAuthoritySchedule {
        version: 2,
        producers: names
            .iter()
            .zip(keys)
            .map(|(&name, key)| {
                let mut keys = vec![KeyWeight {
                    key: key.public_key(),
                    weight: 1,
                }];
                if name == names[1] {
                    keys.push(KeyWeight {
                        key: second_key.public_key(),
                        weight: 1,
                    });
                }
                ProducerAuthority {
                    producer_name: name,
                    authority: BlockSigningAuthority::V0(BlockSigningAuthorityV0 {
                        threshold: keys.len() as u32,
                        keys,
                    }),
                }
            })
            .collect(),
    };

    let registry = FeatureSet::empty();
    let mut state = LegacyDposState::from_genesis(
        Checksum256([9; 32]),
        BlockSlot::ZERO,
        genesis.public_key(),
        TimingSpec::ANTELOPE_500MS,
    )
    .unwrap();
    let mut history = vec![state.block_id()];
    let mut pending_hash = sha256(&initial.to_fc_bytes().unwrap());
    // slot, signer (index 3 is eosio), confirmed, expected proposed LIB, actual LIB, active version.
    let executed_v1 = schedule::normalize_legacy(&legacy).unwrap().0;
    let wtmsig_queue = [ProtocolFeature::WtmsigBlockSignatures.default_digest()];
    let trace = [
        (1, 3, 0, 2, 0, 0),
        (2, 3, 0, 3, 2, 0),
        (3, 3, 0, 4, 3, 1),
        (12, 1, 1, 4, 3, 1),
        (25, 2, 2, 4, 3, 1),
        (36, 0, 3, 5, 4, 1),
        (49, 1, 2, 6, 4, 1),
        (62, 2, 2, 7, 4, 1),
        (72, 0, 2, 8, 5, 1),
        (84, 1, 2, 9, 6, 1),
        (96, 2, 2, 10, 7, 1),
        (108, 0, 2, 11, 8, 1),
        (120, 1, 2, 12, 9, 1),
        (132, 2, 2, 13, 10, 2),
        (144, 0, 2, 14, 11, 2),
        (156, 1, 2, 15, 12, 2),
    ];
    for (slot, signer, confirmed, proposal, lib, active_version) in trace {
        let height = state.block_num() + 1;
        // A setprods in block 2 proposes v1. Block 4 queues WTMSIG, which activates
        // before block 5 executes the weighted proposal. Its height becomes LIB at block 10.
        let execution = LegacyExecutionContext {
            proposed_schedule: match height {
                3 => Some(LegacyScheduleProposal {
                    block_num: 2,
                    schedule: &executed_v1,
                }),
                6..=10 => Some(LegacyScheduleProposal {
                    block_num: 5,
                    schedule: &weighted,
                }),
                _ => None,
            },
            preactivated_features: if height == 5 { &wtmsig_queue } else { &[] },
        };
        let mut header = BlockHeader {
            timestamp: BlockSlot(slot),
            previous: state.block_id(),
            confirmed,
            schedule_version: state.active_schedule().version,
            producer: names.get(signer).copied().unwrap_or(EOSIO_ACCOUNT),
            ..Default::default()
        };
        if height == 2 {
            header.header_extensions.push(
                HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
                    protocol_features: vec![ProtocolFeature::PreactivateFeature.default_digest()],
                })
                .to_extension()
                .unwrap(),
            );
        }
        if height == 3 {
            header.new_producers = Some(legacy.clone());
            pending_hash = sha256(&legacy.to_fc_bytes().unwrap());
        }
        if height == 5 {
            header.header_extensions.push(
                HeaderExtension::ProtocolFeatureActivation(ProtocolFeatureActivation {
                    protocol_features: vec![
                        ProtocolFeature::WtmsigBlockSignatures.default_digest(),
                    ],
                })
                .to_extension()
                .unwrap(),
            );
        }
        if height == 10 {
            header.header_extensions.push(
                HeaderExtension::ProducerScheduleChange(ProducerScheduleChangeExtension(
                    weighted.clone(),
                ))
                .to_extension()
                .unwrap(),
            );
            pending_hash = sha256(&weighted.to_fc_bytes().unwrap());
        }
        let key = keys.get(signer).copied().unwrap_or(&genesis);
        let mut signers = vec![key];
        if height == 17 {
            // This producer's first block under its new 2-of-2 K1/R1 authority.
            let partial = signed_block(header.clone(), &history, pending_hash, &signers);
            assert!(matches!(
                state.apply_block(&partial, &registry, execution),
                Err(LegacyDposError::Signing(_))
            ));
            signers.push(&second_key);
        }
        let block = signed_block(header.clone(), &history, pending_hash, &signers);
        if height == 17 {
            let mut malformed = block.clone();
            malformed.block_extensions[0].data.push(0);
            assert!(matches!(
                state.apply_block(&malformed, &registry, execution),
                Err(LegacyDposError::Schedule(ScheduleError::Codec(_)))
            ));
        }
        if height == 14 {
            // Fork one block before v2 would have promoted. IF genesis drops the
            // pending producer list, but the old signing digest remains in use.
            use antelope_primitives::{FinalityExtension, QcClaim};

            let ext = HeaderExtension::Finality(FinalityExtension {
                qc_claim: QcClaim {
                    block_num: height,
                    is_strong_qc: false,
                },
                new_finalizer_policy_diff: None,
                new_proposer_policy_diff: None,
            })
            .to_extension()
            .unwrap();
            let mut if_header = header.clone();
            if_header.header_extensions.push(ext.clone());
            let if_genesis = signed_block(if_header, &history, pending_hash, &signers);
            let crossed = state
                .authenticate_block(
                    &if_genesis,
                    &registry,
                    execution,
                    HeaderMode::Replay { if_genesis: true },
                )
                .unwrap();
            assert!(crossed.pending_schedule().is_none());
            let mut if_history = history.clone();
            if_history.push(crossed.block_id());
            let next = signed_block(
                BlockHeader {
                    timestamp: BlockSlot(132),
                    previous: crossed.block_id(),
                    confirmed: 2,
                    schedule_version: 1,
                    producer: names[2],
                    header_extensions: vec![ext],
                    ..Default::default()
                },
                &if_history,
                pending_hash,
                &[keys[2]],
            );
            let critical = crossed
                .authenticate_block(
                    &next,
                    &registry,
                    execution,
                    HeaderMode::Replay { if_genesis: false },
                )
                .unwrap();
            assert_eq!(critical.last_irreversible_block_num(), 10);
            assert_eq!(critical.active_schedule().version, 1);
        }
        if height == 3 || height == 10 {
            let no_proposal = LegacyExecutionContext {
                proposed_schedule: None,
                ..execution
            };
            assert!(matches!(
                state.apply_block(&block, &registry, no_proposal),
                Err(LegacyDposError::Proposal(_))
            ));
            let mut missing_header = header.clone();
            missing_header.new_producers = None;
            missing_header.header_extensions.clear();
            let missing = signed_block(missing_header, &history, state.pending_hash, &signers);
            assert!(matches!(
                state.apply_block(&missing, &registry, execution),
                Err(LegacyDposError::Proposal(_))
            ));
        }
        if height == 5 {
            let unqueued = LegacyExecutionContext {
                preactivated_features: &[],
                ..execution
            };
            assert!(matches!(
                state.apply_block(&block, &registry, unqueued),
                Err(LegacyDposError::Preactivation(_))
            ));
            let mut omitted = header.clone();
            omitted.header_extensions.clear();
            let skipped = signed_block(omitted, &history, pending_hash, &signers);
            assert!(matches!(
                state.apply_block(&skipped, &registry, execution),
                Err(LegacyDposError::Preactivation(_))
            ));
        }
        if height == 3 || height == 15 {
            let incorrect = signed_block(header.clone(), &history, Checksum256::ZERO, &signers);
            assert!(matches!(
                state.apply_block(&incorrect, &registry, execution),
                Err(LegacyDposError::Signing(_))
            ));
        }
        if height == 4 {
            let mut overlapping = header.clone();
            overlapping.new_producers = Some(legacy.clone());
            let conflicting = signed_block(overlapping, &history, pending_hash, &signers);
            assert!(matches!(
                state.apply_block(&conflicting, &registry, execution),
                Err(LegacyDposError::Proposal(_))
            ));
        }
        if height == 5 {
            let mut early = header.clone();
            early.header_extensions.push(
                HeaderExtension::ProducerScheduleChange(ProducerScheduleChangeExtension(
                    weighted.clone(),
                ))
                .to_extension()
                .unwrap(),
            );
            let premature = signed_block(early, &history, pending_hash, &signers);
            assert!(matches!(
                state.apply_block(&premature, &registry, execution),
                Err(LegacyDposError::Schedule(_))
            ));
        }
        if height == 8 {
            let mut wrong_slot = header.clone();
            wrong_slot.timestamp = BlockSlot(60); // carol's turn, still signed by bob
            let skipped = signed_block(wrong_slot, &history, pending_hash, &signers);
            assert!(matches!(
                state.apply_block(&skipped, &registry, execution),
                Err(LegacyDposError::Producer { .. })
            ));
        }
        let previous = state;
        state = previous.apply_block(&block, &registry, execution).unwrap();
        // Restore every parent, including the promotion block signed by the *old*
        // producer and blocks carrying additional WTMSIG signatures.
        let authority = &previous
            .scheduled_producer(block.signed_header.header.timestamp)
            .authority;
        let checkpoint = state.encode_checkpoint(&block, authority).unwrap();
        if header.schedule_version != active_version {
            // The old signer still verifies, but the promoted schedule must be the
            // very one committed by the retained pending-schedule digest.
            let mut tampered = state.clone();
            Arc::make_mut(&mut tampered.active).producers.swap(0, 1);
            let bytes = tampered.encode_checkpoint(&block, authority).unwrap();
            assert!(matches!(
                LegacyDposState::decode_checkpoint(&bytes, previous.timing),
                Err(LegacyDposError::Checkpoint("invalid promotion"))
            ));
        }
        if height == 17 {
            use antelope_state::{ChainState, MemBackend, ReversibleLimits};

            let store = Arc::new(MemBackend::new());
            let open = || ChainState::with_backend(Arc::clone(&store), ReversibleLimits::default());
            let mut db = open();
            db.set_committed_lib_block_num(height - 1);
            let mut session = db.open_block_session().unwrap();
            session
                .put_block_state_raw_staged(checkpoint.clone())
                .unwrap();
            session
                .commit_block_without_write_set(height, state.block_id())
                .unwrap();
            db.commit_irreversible_with_sync(height, true).unwrap();
            drop(db);
            let durable = open().get_block_state_raw().unwrap().unwrap();
            let (restored, _) =
                LegacyDposState::decode_checkpoint(&durable, previous.timing).unwrap();
            assert_eq!(restored.block_id(), block.block_id().unwrap());
        }
        (state, _) = LegacyDposState::decode_checkpoint(&checkpoint, previous.timing).unwrap();
        assert_eq!(state.block_id(), block.block_id().unwrap());
        assert_eq!(state.block_num(), height);
        assert_eq!(
            (
                state.proposed_irreversible_block_num(),
                state.last_irreversible_block_num(),
                state.active_schedule().version
            ),
            (proposal, lib, active_version),
            "block {height}"
        );
        assert_eq!(
            state.pending_schedule().map(|(n, _)| n),
            match height {
                3 => Some(3),
                10..=14 => Some(10),
                _ => None,
            }
        );
        history.push(state.block_id());
    }
}

#[test]
fn rejects_unlinked_blocks_stale_slots_and_uncommitted_receipts() {
    use antelope_primitives::{TransactionReceipt, TransactionReceiptTrx};
    let execution = LegacyExecutionContext {
        proposed_schedule: None,
        preactivated_features: &[],
    };
    let key = PrivateKey::from_k1_bytes([6; 32]).unwrap();
    let registry = FeatureSet::empty();
    let state = LegacyDposState::from_genesis(
        Checksum256([1; 32]),
        BlockSlot(90),
        key.public_key(),
        TimingSpec::ALCOR_200MS,
    )
    .unwrap();
    let history = [state.block_id()];
    let hash = sha256(
        &single_key_schedule(0, &[(EOSIO_ACCOUNT, &key)])
            .to_fc_bytes()
            .unwrap(),
    );
    let header = BlockHeader {
        timestamp: BlockSlot(91),
        producer: EOSIO_ACCOUNT,
        confirmed: 0,
        previous: history[0],
        ..Default::default()
    };
    let good = signed_block(header, &history, hash, &[&key]);
    let mut invalid = good.clone();
    invalid.signed_header.header.previous = Checksum256::ZERO;
    assert!(matches!(
        state.apply_block(&invalid, &registry, execution),
        Err(LegacyDposError::Previous(_))
    ));
    invalid = good.clone();
    invalid.signed_header.header.timestamp = BlockSlot(90);
    assert!(matches!(
        state.apply_block(&invalid, &registry, execution),
        Err(LegacyDposError::Timestamp)
    ));
    invalid = good.clone();
    invalid.transactions.push(TransactionReceipt {
        header: Default::default(),
        trx: TransactionReceiptTrx::Id(Checksum256([17; 32])),
    });
    assert!(matches!(
        state.apply_block(&invalid, &registry, execution),
        Err(LegacyDposError::TransactionRoot(_))
    ));
    assert_eq!(
        state
            .apply_block(&good, &registry, execution)
            .unwrap()
            .block_num(),
        2
    );
}
