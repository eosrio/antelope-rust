//! Contract-generated transactions, following Spring apply_context.cpp:419-622.

use antelope_primitives::Extension;
use antelope_state::generated_trx_billable_size;
use antelope_state::types::{AccountRamCorrectionRow, GeneratedTransactionRow};

use super::*;
use crate::state_adapter::validate_referenced_accounts;
use crate::trx::TRANSACTION_ID_NET_USAGE;

fn execution_error(reason: impl ToString) -> HostError {
    HostError::Execution {
        reason: reason.to_string(),
    }
}

impl<B: FinalizedBackend> ApplyHostBackend<'_, B> {
    pub(super) fn schedule_deferred_transaction(
        &mut self,
        sender_id: u128,
        payer: Name,
        mut trx: Transaction,
        replace_existing: bool,
    ) -> Result<(), HostError> {
        if !trx.context_free_actions.is_empty() {
            return Err(execution_error(
                "context free actions are not currently allowed in generated transactions",
            ));
        }
        validate_referenced_accounts(self.state, &trx, false, self.block_num)
            .map_err(execution_error)?;
        self.prepare_deferred_header(sender_id, &mut trx)?;

        // A privileged contract may have changed these parameters in this same action.
        let cfg = self
            .state
            .get_global_property()
            .map_err(state_err)?
            .ok_or_else(|| execution_error("global_property_object missing"))?
            .configuration;
        let net_usage = self
            .deferred_net_usage
            .checked_add(u64::from(cfg.base_per_transaction_net_usage) + TRANSACTION_ID_NET_USAGE)
            .ok_or_else(|| execution_error("deferred transaction NET usage overflow"))?;
        // Spring apply_context.cpp:470-474 charges before payer/authority checks
        // or modifying the generated transaction, even if it would be replaced.
        if net_usage > self.remaining_net {
            self.rejected_deferred_net_usage = Some(net_usage);
            return Err(execution_error("send_deferred exceeds remaining NET"));
        }
        let delay_us = i64::from(trx.header.delay_sec.0) * 1_000_000;
        if !self.privileged {
            self.authorize_deferred(payer, &trx.actions, delay_us)?;
        }

        let delay_until = self
            .pending_block_time_us
            .checked_add(delay_us)
            .ok_or_else(|| execution_error("deferred transaction delay overflow"))?;
        let expiration = delay_until
            .checked_add(i64::from(cfg.deferred_trx_expiration_window) * 1_000_000)
            .ok_or_else(|| execution_error("deferred transaction expiration overflow"))?;
        let packed_trx = trx.to_fc_bytes().map_err(execution_error)?;
        let row = GeneratedTransactionRow {
            trx_id: antelope_crypto::sha256(&packed_trx).0,
            sender: self.receiver.as_u64(),
            sender_id,
            payer: payer.as_u64(),
            published: self.pending_block_time_us,
            delay_until,
            expiration,
            packed_trx,
        };
        self.store_deferred(row, replace_existing)?;
        self.deferred_net_usage = net_usage;
        Ok(())
    }

    fn prepare_deferred_header(
        &self,
        sender_id: u128,
        trx: &mut Transaction,
    ) -> Result<(), HostError> {
        if !self
            .features
            .is_activated(ProtocolFeature::NoDuplicateDeferredId)
        {
            let head_slot = self.block_num.wrapping_sub(1) as u16;
            let head = self
                .state
                .get_block_summary(head_slot)
                .map_err(state_err)?
                .ok_or_else(|| execution_error("missing head block summary for send_deferred"))?;
            trx.header.set_reference_block(&Checksum256(head.block_id));
            trx.header.expiration =
                u32::try_from(self.pending_block_time_us.saturating_add(999_999) / 1_000_000)
                    .map_err(|_| execution_error("deferred transaction expiration out of range"))?;
            return Ok(());
        }

        // FC_REFLECT(deferred_transaction_generation_context, (sender_trx_id)(sender_id)(sender)).
        let parent_id = match self.enclosing_transaction_id {
            Some(id) => id,
            None => self.trx.id().map_err(execution_error)?,
        };
        match trx.transaction_extensions.as_slice() {
            [] => {
                let mut context = FcWriter::with_capacity(56);
                context.write_raw(parent_id.as_bytes());
                context.write_raw(&sender_id.to_le_bytes());
                context.write_u64(self.receiver.as_u64());
                trx.transaction_extensions.push(Extension {
                    kind: 0,
                    data: context.into_bytes(),
                });
            }
            [ext] if ext.kind == 0 => {
                // FC unpacks the three fields without requiring EOF. Keep
                // the original bytes, including any tail, for packing and ID.
                let mut reader = FcReader::new(&ext.data);
                let actual_parent = Checksum256::fc_decode(&mut reader).map_err(execution_error)?;
                let actual_id = u128::fc_decode(&mut reader).map_err(execution_error)?;
                let actual_sender = Name::fc_decode(&mut reader).map_err(execution_error)?;
                if (actual_parent, actual_id, actual_sender)
                    != (parent_id, sender_id, self.receiver)
                {
                    return Err(execution_error(
                        "mismatching deferred transaction generation context",
                    ));
                }
            }
            _ => return Err(execution_error("invalid deferred transaction extension")),
        }
        trx.header.expiration = 0;
        trx.header.ref_block_num = 0;
        trx.header.ref_block_prefix = 0;
        Ok(())
    }

    fn authorize_deferred(
        &mut self,
        payer: Name,
        actions: &[Action],
        delay_us: i64,
    ) -> Result<(), HostError> {
        if payer != self.receiver {
            let restricted = self.features.is_activated(ProtocolFeature::RamRestrictions);
            if self.receiver != self.act.account && (restricted || self.is_speculative_block) {
                return Err(execution_error(
                    "cannot bill deferred transaction RAM to another account in notify context",
                ));
            }
            if restricted {
                if !self.has_auth(payer) {
                    return Err(execution_error(format!(
                        "deferred transaction RAM payer {payer} did not authorize the action"
                    )));
                }
            } else {
                self.require_auth(payer)?;
            }
        }

        // Pre-RESTRICT_ACTION_TO_SELF the authority failure was subjective for
        // an all-self transaction. Historical blocks still replay under that rule.
        if !self.is_speculative_block
            && !self
                .features
                .is_activated(ProtocolFeature::RestrictActionToSelf)
            && actions.iter().all(|a| a.account == self.receiver)
        {
            return Ok(());
        }
        let code = PermissionLevel {
            actor: self.receiver,
            permission: well_known_name("eosio.code"),
        };
        let cfg = AuthCheckConfig {
            max_authority_depth: self.max_authority_depth,
            max_transaction_delay_sec: self.max_transaction_delay_sec,
            provided_delay_us: delay_us,
            allow_unused_keys: false,
            fix_linkauth_restriction_activated: self
                .features
                .is_activated(ProtocolFeature::FixLinkauthRestriction),
            block_num: self.block_num,
        };
        check_actions_authorization(
            &StatePermissionLookup(self.state),
            actions,
            &BTreeSet::new(),
            &BTreeSet::from([code]),
            &BTreeSet::new(),
            &cfg,
        )
        .map_err(execution_error)
    }

    fn store_deferred(
        &mut self,
        mut row: GeneratedTransactionRow,
        replace_existing: bool,
    ) -> Result<(), HostError> {
        let old = self
            .state
            .get_generated_transaction_by_sender_id(row.sender, row.sender_id)
            .map_err(state_err)?;
        let mut deltas = StackRamDeltas::new();
        if let Some(old) = &old {
            if !replace_existing {
                return Err(execution_error(
                    "deferred transaction with the same sender_id already exists",
                ));
            }
            let refund = generated_trx_billable_size(old.packed_trx.len());
            if self.features.is_activated(ProtocolFeature::ReplaceDeferred) {
                deltas.push(old.payer, -(refund as i64));
            } else {
                if self.is_speculative_block {
                    return Err(execution_error(
                        "replacing a deferred transaction is temporarily disabled",
                    ));
                }
                // The legacy bug retained the ID and kept charging the old RAM until
                // REPLACE_DEFERRED activation (state_adapter::apply_deferred_ram_corrections).
                row.trx_id = old.trx_id;
                let mut correction = self
                    .state
                    .get_account_ram_correction(old.payer)
                    .map_err(state_err)?
                    .unwrap_or(AccountRamCorrectionRow {
                        name: old.payer,
                        ram_correction: 0,
                    });
                correction.ram_correction = correction
                    .ram_correction
                    .checked_add(refund)
                    .ok_or_else(|| execution_error("deferred RAM correction overflow"))?;
                self.state
                    .put_account_ram_correction(&correction)
                    .map_err(state_err)?;
            }
        }
        // ChainState::put_generated_transaction is an upsert. Preserve the unique
        // by_trx_id index even when different senders produce the same legacy bytes.
        if old.as_ref().is_none_or(|old| old.trx_id != row.trx_id)
            && self
                .state
                .get_generated_transaction(&row.trx_id)
                .map_err(state_err)?
                .is_some()
        {
            return Err(execution_error("duplicate generated transaction ID"));
        }
        deltas.push(
            row.payer,
            generated_trx_billable_size(row.packed_trx.len()) as i64,
        );
        self.record_stack_ram_deltas(deltas)?;
        if let Some(old) = old {
            self.state
                .delete_generated_transaction(&old.trx_id)
                .map_err(state_err)?;
        }
        self.state
            .put_generated_transaction(&row)
            .map_err(state_err)
    }
}

#[cfg(test)]
mod tests {
    use antelope_state::types::{AccountRow, ChainConfig, GlobalPropertyRow, ResourceUsageRow};
    use antelope_state::{MemBackend, ReversibleLimits};

    use super::super::tests::dummy_params;
    use super::*;
    use crate::authority::{Authority, PermissionLevelWeight, WaitWeight};
    use crate::state_adapter::{ChainPermissionRow, put_chain_permission};
    use ProtocolFeature::*;

    const SENDER_ID: u128 = (1 << 109) + 23;

    fn features(active: &[ProtocolFeature]) -> FeatureSet {
        let mut set = FeatureSet::empty();
        for feature in active {
            set.activate_digest_at(feature.default_digest(), 1);
        }
        set
    }

    fn transaction() -> Transaction {
        let alice = well_known_name("alice");
        let mut trx = Transaction::default();
        trx.header.delay_sec = VarUint32(2);
        trx.header.expiration = 100;
        trx.header.ref_block_num = 12;
        trx.header.ref_block_prefix = 34;
        trx.actions.push(Action {
            account: alice,
            name: well_known_name("next"),
            authorization: vec![PermissionLevel {
                actor: alice,
                permission: well_known_name("active"),
            }],
            data: vec![],
        });
        trx
    }

    fn state() -> ChainState<MemBackend> {
        let mut state = ChainState::new_in_memory(ReversibleLimits::default());
        let mut head = [0; 32];
        head[..4].copy_from_slice(&0x10017u32.to_be_bytes());
        head[8..12].copy_from_slice(&0x12345678u32.to_le_bytes());
        state.record_block_summary(0x10017, head).unwrap();
        state
            .put_global_property(&GlobalPropertyRow {
                proposed_schedule_block_num: None,
                proposed_schedule: Default::default(),
                configuration: ChainConfig {
                    base_per_transaction_net_usage: 13,
                    deferred_trx_expiration_window: 60,
                    ..Default::default()
                },
                chain_id: [0; 32],
                wasm_configuration: Default::default(),
            })
            .unwrap();
        for actor in [well_known_name("alice"), well_known_name("bob")] {
            state
                .put_account(&AccountRow {
                    name: actor.as_u64(),
                    creation_date: 0,
                    abi: vec![],
                })
                .unwrap();
            state
                .put_resource_usage(&ResourceUsageRow {
                    owner: actor.as_u64(),
                    ram_usage: 0,
                    net_usage: Default::default(),
                    cpu_usage: Default::default(),
                })
                .unwrap();
            // Sending requires both the specific contract's code and a two-second wait.
            put_chain_permission(
                &mut state,
                &ChainPermissionRow {
                    owner: actor.as_u64(),
                    name: well_known_name("active").as_u64(),
                    parent: well_known_name("owner").as_u64(),
                    last_used: 0,
                    last_updated: 0,
                    auth: Authority {
                        threshold: 2,
                        keys: vec![],
                        accounts: vec![PermissionLevelWeight {
                            permission: PermissionLevel {
                                actor,
                                permission: well_known_name("eosio.code"),
                            },
                            weight: 1,
                        }],
                        waits: vec![WaitWeight {
                            wait_sec: 2,
                            weight: 1,
                        }],
                    },
                },
            )
            .unwrap();
        }
        state
    }

    fn host<'a>(
        state: &'a mut ChainState<MemBackend>,
        features: &'a FeatureSet,
        parent: &'a Transaction,
    ) -> ApplyHostBackend<'a, MemBackend> {
        let mut params = dummy_params(
            features,
            &parent.actions[0],
            parent,
            well_known_name("alice"),
        );
        params.privileged = false;
        params.pending_block_time_us = 11_500_000;
        params.block_num = 0x10018;
        ApplyHostBackend::new(state, params)
    }

    fn scheduled(h: &ApplyHostBackend<'_, MemBackend>) -> GeneratedTransactionRow {
        h.state
            .get_generated_transaction_by_sender_id(h.receiver.as_u64(), SENDER_ID)
            .unwrap()
            .unwrap()
    }

    #[test]
    fn generation_context_retains_trailing_bytes_in_child_id() {
        let mut state = state();
        let set = features(&[ReplaceDeferred, NoDuplicateDeferredId, RestrictActionToSelf]);
        let parent = transaction();
        let mut h = host(&mut state, &set, &parent);
        let payer = h.receiver;
        h.send_deferred(SENDER_ID, payer, &parent.to_fc_bytes().unwrap(), false)
            .unwrap();
        let original = scheduled(&h);
        let mut trx = Transaction::fc_decode(&mut FcReader::new(&original.packed_trx)).unwrap();
        trx.transaction_extensions[0]
            .data
            .extend_from_slice(&[0, 0xff, 7]);
        let packed = trx.to_fc_bytes().unwrap();
        h.send_deferred(SENDER_ID, payer, &packed, true).unwrap();
        let stored = scheduled(&h);
        assert_ne!(stored.trx_id, original.trx_id);
        assert_eq!(stored.trx_id, trx.id().unwrap().0);
        assert_eq!(stored.packed_trx, packed);
    }

    #[test]
    fn send_checks_cumulative_net_at_current_price_before_payer_and_storage() {
        let mut state = state();
        let set = features(&[ReplaceDeferred, NoDuplicateDeferredId, RamRestrictions]);
        let parent = transaction();
        let bytes = parent.to_fc_bytes().unwrap();
        let mut h = host(&mut state, &set, &parent).with_remaining_net(92);
        h.send_deferred(SENDER_ID, h.receiver, &bytes, false)
            .unwrap();
        let original = scheduled(&h);

        // A changed base affects the next charge, but not the original allowance.
        let mut gp = h.state.get_global_property().unwrap().unwrap();
        gp.configuration.base_per_transaction_net_usage = 16;
        h.state.put_global_property(&gp).unwrap();
        let err = h
            .send_deferred(SENDER_ID, well_known_name("bob"), &bytes, false)
            .unwrap_err();
        assert!(err.to_string().contains("remaining NET"), "{err}");
        assert_eq!(scheduled(&h), original);
        let out = h.into_outputs();
        assert_eq!(out.deferred_net_usage, 45);
        assert_eq!(out.rejected_deferred_net_usage, Some(93));
        assert_eq!(out.ram_deltas.as_slice().len(), 1);
    }

    #[test]
    fn generation_context_uses_parent_id_and_rejects_malformed_or_duplicate_extensions() {
        let mut state = state();
        let set = features(&[ReplaceDeferred, NoDuplicateDeferredId, RestrictActionToSelf]);
        let parent = transaction();
        let mut h =
            host(&mut state, &set, &parent).with_enclosing_transaction_id(Checksum256([9; 32]));
        let alice = h.receiver;
        let mut trx = transaction();
        h.send_deferred(SENDER_ID, alice, &trx.to_fc_bytes().unwrap(), false)
            .unwrap();
        let row = scheduled(&h);
        assert_eq!(
            (row.published, row.delay_until, row.expiration),
            (11_500_000, 13_500_000, 73_500_000)
        );
        trx.header.expiration = 0;
        trx.header.ref_block_num = 0;
        trx.header.ref_block_prefix = 0;
        let mut data = vec![9; 32];
        data.extend_from_slice(&SENDER_ID.to_le_bytes());
        data.extend_from_slice(&alice.as_u64().to_le_bytes());
        trx.transaction_extensions.push(Extension { kind: 0, data });
        assert_eq!(row.packed_trx, trx.to_fc_bytes().unwrap());
        assert_eq!(row.trx_id, trx.id().unwrap().0);
        h.send_deferred(SENDER_ID, alice, &row.packed_trx, true)
            .unwrap();
        for offset in [0, 32, 48] {
            let mut bad = trx.clone();
            bad.transaction_extensions[0].data[offset] ^= 1;
            assert!(
                h.send_deferred(SENDER_ID, alice, &bad.to_fc_bytes().unwrap(), true)
                    .is_err()
            );
        }
        let mut truncated = trx.clone();
        truncated.transaction_extensions[0].data.pop();
        assert!(
            h.send_deferred(SENDER_ID, alice, &truncated.to_fc_bytes().unwrap(), true)
                .is_err()
        );
        let mut bad = trx.clone();
        bad.transaction_extensions[0].kind = 1;
        assert!(
            h.send_deferred(SENDER_ID, alice, &bad.to_fc_bytes().unwrap(), true)
                .is_err()
        );
        trx.transaction_extensions
            .push(trx.transaction_extensions[0].clone());
        assert!(
            h.send_deferred(SENDER_ID, alice, &trx.to_fc_bytes().unwrap(), true)
                .is_err()
        );
        assert_eq!(scheduled(&h), row);
        assert_eq!(h.into_outputs().deferred_net_usage, 90);

        // Scheduled parents can have a historical receipt ID different from their body ID.
        let mut h = host(&mut state, &set, &parent);
        h.send_deferred(SENDER_ID, alice, &parent.to_fc_bytes().unwrap(), true)
            .unwrap();
        let generated = Transaction::from_fc_bytes(&scheduled(&h).packed_trx).unwrap();
        assert_eq!(
            &generated.transaction_extensions[0].data[..32],
            parent.id().unwrap().as_bytes()
        );
    }

    #[test]
    fn legacy_tapos_collision_and_replacement_keep_old_id_and_accrue_ram_corrections() {
        let mut state = state();
        let set = FeatureSet::empty();
        let parent = transaction();
        let mut h = host(&mut state, &set, &parent);
        let alice = h.receiver;
        let mut trx = transaction();
        let bytes = trx.to_fc_bytes().unwrap();
        h.send_deferred(SENDER_ID, alice, &bytes, false).unwrap();
        let first = scheduled(&h);
        let header = Transaction::from_fc_bytes(&first.packed_trx)
            .unwrap()
            .header;
        assert_eq!(
            (
                header.expiration,
                header.ref_block_num,
                header.ref_block_prefix
            ),
            (12, 0x17, 0x12345678)
        );
        assert!(h.send_deferred(SENDER_ID + 1, alice, &bytes, true).is_err());
        assert!(h.send_deferred(SENDER_ID, alice, &bytes, false).is_err());
        h.is_speculative_block = true;
        assert!(h.send_deferred(SENDER_ID, alice, &bytes, true).is_err());
        h.is_speculative_block = false;
        assert_eq!(scheduled(&h), first);
        let mut correction = 0;
        for value in [1, 2] {
            correction += generated_trx_billable_size(scheduled(&h).packed_trx.len());
            trx.actions[0].data.push(value);
            h.send_deferred(SENDER_ID, alice, &trx.to_fc_bytes().unwrap(), true)
                .unwrap();
            let row = scheduled(&h);
            assert_eq!(row.trx_id, first.trx_id);
            assert_ne!(row.trx_id, antelope_crypto::sha256(&row.packed_trx).0);
        }
        assert_eq!(
            h.state
                .get_account_ram_correction(alice.as_u64())
                .unwrap()
                .unwrap()
                .ram_correction,
            correction
        );
        assert!(h.cancel_deferred(SENDER_ID).unwrap());
        assert_eq!(
            h.state
                .get_resource_usage(alice.as_u64())
                .unwrap()
                .unwrap()
                .ram_usage,
            correction
        );
        assert_eq!(h.into_outputs().deferred_net_usage, 135);
    }

    #[test]
    fn replacement_refunds_old_payer_and_cancel_is_receiver_scoped() {
        let mut state = state();
        let set = features(&[ReplaceDeferred, RamRestrictions]);
        let bob = well_known_name("bob");
        let mut parent = transaction();
        parent.actions[0].authorization[0].actor = bob;
        let mut h = host(&mut state, &set, &parent);
        let alice = h.receiver;
        let mut trx = transaction();
        h.send_deferred(SENDER_ID, bob, &trx.to_fc_bytes().unwrap(), false)
            .unwrap();
        let old = scheduled(&h);
        let old_size = generated_trx_billable_size(old.packed_trx.len()) as i64;
        trx.actions[0].data.push(1);
        h.send_deferred(SENDER_ID, alice, &trx.to_fc_bytes().unwrap(), true)
            .unwrap();
        let row = scheduled(&h);
        assert_ne!(row.trx_id, old.trx_id);
        assert_eq!(row.trx_id, antelope_crypto::sha256(&row.packed_trx).0);
        assert!(
            h.state
                .get_generated_transaction(&old.trx_id)
                .unwrap()
                .is_none()
        );
        h.receiver = bob;
        assert!(!h.cancel_deferred(SENDER_ID).unwrap());
        h.receiver = alice;
        assert!(h.cancel_deferred(SENDER_ID).unwrap());
        assert!(!h.cancel_deferred(SENDER_ID).unwrap());
        assert!(
            h.state
                .get_generated_transaction(&row.trx_id)
                .unwrap()
                .is_none()
        );
        for payer in [alice, bob] {
            assert_eq!(
                h.state
                    .get_resource_usage(payer.as_u64())
                    .unwrap()
                    .unwrap()
                    .ram_usage,
                0
            );
        }
        let out = h.into_outputs();
        let new_size = generated_trx_billable_size(row.packed_trx.len()) as i64;
        let changes: Vec<_> = out
            .ram_deltas
            .as_slice()
            .iter()
            .map(|d| (Name::from_raw(d.account), d.delta))
            .collect();
        assert_eq!(
            changes,
            [
                (bob, old_size),
                (bob, -old_size),
                (alice, new_size),
                (alice, -new_size)
            ]
        );
        assert_eq!(out.validate_ram_usage, BTreeSet::from([alice, bob]));
        assert_eq!(out.deferred_net_usage, 90);
    }

    #[test]
    fn self_bypass_is_replay_only_and_code_authorization_uses_the_requested_delay() {
        let parent = transaction();
        let mut trx = transaction();
        trx.header.delay_sec = VarUint32(1);
        let bytes = trx.to_fc_bytes().unwrap();
        for (restricted, speculative, accepted) in [
            (false, false, true),
            (false, true, false),
            (true, false, false),
            (true, true, false),
        ] {
            let mut state = state();
            let set = if restricted {
                features(&[RestrictActionToSelf])
            } else {
                FeatureSet::empty()
            };
            let mut h = host(&mut state, &set, &parent).with_speculative_block(speculative);
            assert_eq!(
                h.send_deferred(SENDER_ID, h.receiver, &bytes, false)
                    .is_ok(),
                accepted
            );
        }
        let mut state = state();
        let set = FeatureSet::empty();
        let mut h = host(&mut state, &set, &parent);
        trx.actions[0].account = well_known_name("bob");
        assert!(
            h.send_deferred(SENDER_ID, h.receiver, &trx.to_fc_bytes().unwrap(), false)
                .is_err()
        );
        trx.header.delay_sec = VarUint32(2);
        h.send_deferred(SENDER_ID, h.receiver, &trx.to_fc_bytes().unwrap(), false)
            .unwrap();
    }

    #[test]
    fn payer_authority_notify_rules_and_privileged_reference_checks() {
        let mut state = state();
        let mut parent = transaction();
        let trx = transaction();
        let bytes = trx.to_fc_bytes().unwrap();
        let bob = well_known_name("bob");
        let restricted = features(&[RamRestrictions]);
        assert!(
            host(&mut state, &restricted, &parent)
                .send_deferred(SENDER_ID, bob, &bytes, false)
                .is_err()
        );

        parent.actions[0].account = bob;
        parent.actions[0].authorization[0].actor = bob;
        let legacy = FeatureSet::empty();
        let mut h = host(&mut state, &legacy, &parent).with_speculative_block(true);
        assert!(h.send_deferred(SENDER_ID, bob, &bytes, false).is_err());
        h.is_speculative_block = false;
        h.send_deferred(SENDER_ID, bob, &bytes, false).unwrap();
        assert!(h.cancel_deferred(SENDER_ID).unwrap());

        let mut h = host(&mut state, &restricted, &parent);
        assert!(h.send_deferred(SENDER_ID, bob, &bytes, false).is_err());
        h.privileged = true;
        let mut bad = trx.clone();
        bad.context_free_actions.push(trx.actions[0].clone());
        bad.context_free_actions[0].authorization.clear();
        assert!(
            h.send_deferred(SENDER_ID, bob, &bad.to_fc_bytes().unwrap(), false)
                .is_err()
        );
        let mut bad = trx.clone();
        bad.actions[0].authorization.clear();
        assert!(
            h.send_deferred(SENDER_ID, bob, &bad.to_fc_bytes().unwrap(), false)
                .is_err()
        );
        let mut bad = trx;
        bad.actions[0].authorization[0].permission = well_known_name("missing");
        assert!(
            h.send_deferred(SENDER_ID, bob, &bad.to_fc_bytes().unwrap(), false)
                .is_err()
        );
        h.send_deferred(SENDER_ID, bob, &bytes, false).unwrap();
        assert_eq!(h.into_outputs().deferred_net_usage, 45);
    }

    #[test]
    fn stage_one_alone_disables_mutations_after_unpacking_even_read_only() {
        let mut state = state();
        let parent = transaction();
        let bytes = parent.to_fc_bytes().unwrap();
        let active = features(&[Savanna]);
        let mut h = host(&mut state, &active, &parent);
        let alice = h.receiver;
        h.read_only = true;
        assert!(matches!(
            h.send_deferred(SENDER_ID, alice, &bytes, false),
            Err(HostError::ReadOnlyViolation { .. })
        ));
        assert!(matches!(
            h.cancel_deferred(SENDER_ID),
            Err(HostError::ReadOnlyViolation { .. })
        ));
        h.read_only = false;
        h.send_deferred(SENDER_ID, alice, &bytes, false).unwrap();
        let original = scheduled(&h);

        let disabled = features(&[DisableDeferredTrxsStage1]);
        let mut h = host(&mut state, &disabled, &parent);
        h.read_only = true;
        assert!(h.send_deferred(SENDER_ID, alice, &[], true).is_err());
        h.send_deferred(SENDER_ID, alice, &bytes, true).unwrap();
        assert!(!h.cancel_deferred(SENDER_ID).unwrap());
        assert_eq!(scheduled(&h), original);
        let out = h.into_outputs();
        assert!(out.ram_deltas.is_empty());
        assert_eq!(out.deferred_net_usage, 0);
    }
}
