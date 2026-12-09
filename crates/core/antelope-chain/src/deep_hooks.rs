//! Rollback-aware deep streaming events ([`DeepBlockEvent`], [`DeepActionEvent`]) and
//! [`DeepEventSink`] trait for Layer 4 [`crate::SavannaChainController`].
//!
//! 100% domain-agnostic Antelope primitives (no indexer- or application-specific logic):
//! captures canonical `BlockWriteSet` state mutations, flattened action/inline/notification
//! traces in deterministic execution order, fork rollbacks (`BlockReverted`), and Savanna
//! finality / state-commitment transitions (`IrreversibleAdvanced`).

use antelope_primitives::Checksum256;
use antelope_state::{BlockWriteSet, TableMutation};
use serde::{Deserialize, Serialize};

use crate::controller::ChainError;
use crate::trx::{ActionTrace, TransactionTrace};

/// Domain-agnostic executed action trace emitted inside [`DeepBlockEvent::BlockApplied`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DeepActionEvent {
    /// Global consensus action execution sequence (`ActionReceipt::global_sequence`).
    pub global_sequence: u64,
    /// Receiver-scoped action execution sequence (`ActionReceipt::recv_sequence`).
    pub recv_sequence: u64,
    /// Contract account declaring the action (`Action::account`, raw Antelope `Name` bits).
    pub account: u64,
    /// Executing receiver account (`ActionTrace::receiver`, raw Antelope `Name` bits).
    pub receiver: u64,
    /// Action name (`Action::name`, raw Antelope `Name` bits).
    pub name: u64,
    /// Required `(actor, permission)` pairs (raw Antelope `Name` bits).
    pub authorization: Vec<(u64, u64)>,
    /// Raw `fc::raw`-encoded action payload bytes.
    pub data: Vec<u8>,
    /// Raw return value bytes set via `set_action_return_value`.
    pub return_value: Vec<u8>,
    /// Captured contract console output (`prints*`), empty unless `contracts_console` is enabled.
    pub console: String,
    /// Enclosing canonical transaction ID.
    pub trx_id: Checksum256,
}

/// Structured, rollback-aware block lifecycle event emitted by [`crate::SavannaChainController`]
/// when a [`DeepEventSink`] is installed.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DeepBlockEvent {
    /// Emitted once a block has been validated and committed to reversible state.
    BlockApplied {
        /// Committed block height.
        block_num: u32,
        /// Canonical block ID.
        block_id: Checksum256,
        /// Parent block ID (`header.previous`).
        previous_id: Checksum256,
        /// Block timestamp in microseconds since the Unix epoch.
        timestamp_us: i64,
        /// Block producer account (raw Antelope `Name` bits).
        producer: u64,
        /// Last irreversible block height immediately after applying this block.
        lib_block_num: u32,
        /// Deterministic chainbase table write set committed by this block.
        write_set: BlockWriteSet,
        /// Flattened executed top-level, inline, and notification actions in execution order.
        actions: Vec<DeepActionEvent>,
    },
    /// Emitted when a reversible block is popped during a Savanna fork rollback.
    BlockReverted {
        /// Height of the popped block.
        block_num: u32,
        /// Canonical block ID of the popped block.
        block_id: Checksum256,
        /// Restored head block height immediately after popping.
        new_head_block_num: u32,
        /// Restored head block ID immediately after popping.
        new_head_block_id: Checksum256,
        /// Deterministic chainbase pre-image mutations restoring downstream state mirrors
        /// (e.g., WormDB / deep indexers) to the exact state prior to `block_num` (`PRR-079`).
        #[serde(default)]
        restore: Vec<TableMutation>,
    },
    /// Emitted whenever Savanna consensus finality advances LIB (`new_lib > prev_lib`).
    IrreversibleAdvanced {
        /// New last irreversible block height.
        lib_block_num: u32,
        /// Canonical block ID of `lib_block_num`.
        lib_block_id: Checksum256,
        /// Optional state commitment digest returned by the installed `StateCommitmentHook`
        /// for `lib_block_num`.
        state_commitment: Option<Checksum256>,
    },
}

/// Sink receiving structured, rollback-aware [`DeepBlockEvent`] notifications from
/// [`crate::SavannaChainController`].
pub trait DeepEventSink: Send {
    /// Processes one block lifecycle event emitted by the chain controller.
    fn on_deep_event(&mut self, event: DeepBlockEvent) -> Result<(), ChainError>;
}

/// Converts a single [`ActionTrace`] into a [`DeepActionEvent`].
#[must_use]
pub fn action_trace_to_deep_event(trace: &ActionTrace) -> DeepActionEvent {
    let (global_sequence, recv_sequence) = trace
        .receipt
        .as_ref()
        .map_or((0, 0), |r| (r.global_sequence, r.recv_sequence));
    DeepActionEvent {
        global_sequence,
        recv_sequence,
        account: trace.act.account.as_u64(),
        receiver: trace.receiver.as_u64(),
        name: trace.act.name.as_u64(),
        authorization: trace
            .act
            .authorization
            .iter()
            .map(|p| (p.actor.as_u64(), p.permission.as_u64()))
            .collect(),
        data: trace.act.data.clone(),
        return_value: trace.return_value.clone(),
        console: trace.console.clone(),
        trx_id: trace.trx_id,
    }
}

/// Flattens all executed top-level, notification, and inline [`ActionTrace`]s across
/// `traces` into [`DeepActionEvent`]s in exact deterministic execution order.
#[must_use]
pub fn extract_deep_actions(traces: &[TransactionTrace]) -> Vec<DeepActionEvent> {
    let total: usize = traces.iter().map(|t| t.action_traces.len()).sum();
    let mut out = Vec::with_capacity(total);
    for tx in traces {
        for at in &tx.action_traces {
            out.push(action_trace_to_deep_event(at));
        }
    }
    out
}

/// Flattens an optional implicit `eosio::onblock` trace followed by all executed block
/// transaction traces into [`DeepActionEvent`]s in exact deterministic execution order.
#[must_use]
pub fn extract_block_deep_actions(
    onblock_trace: Option<&TransactionTrace>,
    transaction_traces: &[TransactionTrace],
) -> Vec<DeepActionEvent> {
    let total: usize = onblock_trace.map_or(0, |t| t.action_traces.len())
        + transaction_traces
            .iter()
            .map(|t| t.action_traces.len())
            .sum::<usize>();
    let mut out = Vec::with_capacity(total);
    if let Some(onblock) = onblock_trace {
        for at in &onblock.action_traces {
            out.push(action_trace_to_deep_event(at));
        }
    }
    for tx in transaction_traces {
        for at in &tx.action_traces {
            out.push(action_trace_to_deep_event(at));
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::str::FromStr;

    use antelope_primitives::{Action, ActionReceipt, BlockSlot, Name, PermissionLevel, VarUint32};
    use antelope_state::{ChainbaseTable, TableMutation};

    use super::*;

    #[allow(clippy::too_many_arguments)]
    fn mk_trace(
        ordinal: u32,
        global_seq: u64,
        recv_seq: u64,
        account: &str,
        receiver: &str,
        name: &str,
        actor: &str,
        perm: &str,
        data: &[u8],
        ret: &[u8],
        console: &str,
        trx_id: Checksum256,
    ) -> ActionTrace {
        let act = Action {
            account: Name::from_str(account).unwrap(),
            name: Name::from_str(name).unwrap(),
            authorization: vec![PermissionLevel {
                actor: Name::from_str(actor).unwrap(),
                permission: Name::from_str(perm).unwrap(),
            }],
            data: data.to_vec(),
        };
        let receiver_name = Name::from_str(receiver).unwrap();
        ActionTrace {
            action_ordinal: ordinal,
            creator_action_ordinal: if ordinal == 1 { 0 } else { 1 },
            closest_unnotified_ancestor_action_ordinal: 0,
            receipt: Some(ActionReceipt {
                receiver: receiver_name,
                act_digest: Checksum256::ZERO,
                global_sequence: global_seq,
                recv_sequence: recv_seq,
                auth_sequence: BTreeMap::new(),
                code_sequence: VarUint32(1),
                abi_sequence: VarUint32(1),
            }),
            receiver: receiver_name,
            act,
            context_free: false,
            console: console.to_owned(),
            trx_id,
            block_num: 42,
            block_time: BlockSlot(100),
            account_ram_deltas: BTreeMap::new(),
            return_value: ret.to_vec(),
            elapsed_us: 10,
            executed_wasm: true,
        }
    }

    #[test]
    fn extract_deep_actions_preserves_deterministic_execution_order_and_fields() {
        let tx1_id = Checksum256([0x11; 32]);
        let tx2_id = Checksum256([0x22; 32]);
        let tx1 = TransactionTrace {
            id: tx1_id,
            block_num: 42,
            block_time: BlockSlot(100),
            receipt: None,
            net_usage: 64,
            scheduled: false,
            action_traces: vec![
                mk_trace(
                    1,
                    10,
                    1,
                    "eosio.token",
                    "eosio.token",
                    "transfer",
                    "alice",
                    "active",
                    b"pay1",
                    b"ret1",
                    "hi1",
                    tx1_id,
                ),
                mk_trace(
                    2,
                    11,
                    5,
                    "eosio.token",
                    "alice",
                    "transfer",
                    "alice",
                    "active",
                    b"pay1",
                    b"",
                    "",
                    tx1_id,
                ),
                mk_trace(
                    3,
                    12,
                    7,
                    "bob",
                    "bob",
                    "inlineact",
                    "eosio.token",
                    "eosio.code",
                    b"inl",
                    b"ok",
                    "inl-log",
                    tx1_id,
                ),
            ],
        };
        let tx2 = TransactionTrace {
            id: tx2_id,
            block_num: 42,
            block_time: BlockSlot(100),
            receipt: None,
            net_usage: 32,
            scheduled: false,
            action_traces: vec![mk_trace(
                1, 13, 2, "bob", "bob", "ping", "bob", "active", b"p", b"", "", tx2_id,
            )],
        };

        let extracted = extract_deep_actions(&[tx1, tx2]);
        assert_eq!(extracted.len(), 4);
        assert_eq!(
            extracted
                .iter()
                .map(|a| a.global_sequence)
                .collect::<Vec<_>>(),
            vec![10, 11, 12, 13]
        );
        assert_eq!(extracted[0].recv_sequence, 1);
        assert_eq!(
            extracted[0].account,
            Name::from_str("eosio.token").unwrap().as_u64()
        );
        assert_eq!(
            extracted[1].receiver,
            Name::from_str("alice").unwrap().as_u64()
        );
        assert_eq!(extracted[2].return_value, b"ok");
        assert_eq!(extracted[2].console, "inl-log");
        assert_eq!(
            extracted[2].authorization,
            vec![(
                Name::from_str("eosio.token").unwrap().as_u64(),
                Name::from_str("eosio.code").unwrap().as_u64()
            )]
        );
        assert_eq!(extracted[3].trx_id, tx2_id);
    }

    #[test]
    fn deep_block_event_serde_json_round_trips_all_variants() {
        let events = vec![
            DeepBlockEvent::BlockApplied {
                block_num: 105,
                block_id: Checksum256([0xAA; 32]),
                previous_id: Checksum256([0x99; 32]),
                timestamp_us: 1_700_000_000_500_000,
                producer: Name::from_str("proda").unwrap().as_u64(),
                lib_block_num: 103,
                write_set: BlockWriteSet {
                    block_num: 105,
                    block_id: Checksum256([0xAA; 32]),
                    mutations: vec![TableMutation::Upsert {
                        table: ChainbaseTable::KeyValue,
                        key: vec![1, 2, 3],
                        value: vec![4, 5, 6],
                    }],
                },
                actions: vec![DeepActionEvent {
                    global_sequence: 99,
                    recv_sequence: 12,
                    account: 1,
                    receiver: 2,
                    name: 3,
                    authorization: vec![(4, 5)],
                    data: vec![7, 8],
                    return_value: vec![9],
                    console: "log".to_owned(),
                    trx_id: Checksum256([0xBB; 32]),
                }],
            },
            DeepBlockEvent::BlockReverted {
                block_num: 105,
                block_id: Checksum256([0xAA; 32]),
                new_head_block_num: 104,
                new_head_block_id: Checksum256([0x99; 32]),
                restore: vec![
                    TableMutation::Upsert {
                        table: ChainbaseTable::KeyValue,
                        key: vec![1, 2, 3],
                        value: vec![0, 0, 1],
                    },
                    TableMutation::Delete {
                        table: ChainbaseTable::KeyValue,
                        key: vec![9, 9, 9],
                    },
                ],
            },
            DeepBlockEvent::IrreversibleAdvanced {
                lib_block_num: 103,
                lib_block_id: Checksum256([0x88; 32]),
                state_commitment: Some(Checksum256([0xCC; 32])),
            },
        ];

        let encoded = serde_json::to_string(&events).expect("serialize events");
        let decoded: Vec<DeepBlockEvent> = serde_json::from_str(&encoded).expect("deserialize");
        assert_eq!(decoded, events);

        // Legacy JSON without `"restore"` must deserialize cleanly with `restore: []`.
        let legacy_json = serde_json::json!({
            "BlockReverted": {
                "block_num": 105,
                "block_id": Checksum256([0xAA; 32]),
                "new_head_block_num": 104,
                "new_head_block_id": Checksum256([0x99; 32]),
            }
        })
        .to_string();
        let legacy_decoded: DeepBlockEvent =
            serde_json::from_str(&legacy_json).expect("legacy BlockReverted deserializes");
        assert_eq!(
            legacy_decoded,
            DeepBlockEvent::BlockReverted {
                block_num: 105,
                block_id: Checksum256([0xAA; 32]),
                new_head_block_num: 104,
                new_head_block_id: Checksum256([0x99; 32]),
                restore: Vec::new(),
            }
        );
    }
}
