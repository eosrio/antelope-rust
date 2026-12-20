//! Producer priority lane, Phase 1 (`[producer.priority_lane]`, `docs/priority-lane.md`).
//!
//! A producer that opts in reads ordering rules from one contract table and puts the pending
//! transactions those rules lift at the front of the blocks it produces. The node knows no
//! economics: who gets lifted, and for how long, is whatever the contract writes into the
//! table. The lane's share of a block is bounded by
//! [`antelope_chain::PriorityLaneLimits`]; the rest of the block keeps FIFO order.
//!
//! Local production policy only: it never changes validation, P2P relay or API admission, and
//! any table the node cannot use turns the lane off (plain FIFO) until the table changes.

use std::collections::HashMap;
use std::fmt;

use antelope_chain::PriorityLaneLimits;
use antelope_primitives::{Name, Transaction};

/// Contract table holding the rules, read from the contract's own scope.
pub const PRIORITY_RULES_TABLE: Name = Name::from_raw(Name::encode_unchecked("priorules"));

/// Default and largest number of rows the rule table may hold before the node ignores it.
pub const DEFAULT_PRIORITY_MAX_RULES: u32 = 256;
/// Largest accepted `max_rules`: one bounded table read.
pub const MAX_PRIORITY_MAX_RULES: u32 = 1_000;
/// Default share of the block CPU budget the lane may take, in percent.
pub const DEFAULT_PRIORITY_CPU_SHARE_PCT: u8 = 25;
/// Default share of the block NET limit the lane may take, in percent.
pub const DEFAULT_PRIORITY_NET_SHARE_PCT: u8 = 25;
/// Default CPU cap of one lane transaction, in microseconds.
pub const DEFAULT_PRIORITY_MAX_TRX_CPU_US: u64 = 5_000;
/// Default number of lane transactions one account may have in one block.
pub const DEFAULT_PRIORITY_MAX_TRXS_PER_ACCOUNT: u32 = 16;

/// Size of one encoded rule row in bytes.
pub const PRIORITY_RULE_ROW_BYTES: usize = 48;

/// Validated `[producer.priority_lane]` configuration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityLaneConfig {
    /// Account whose `priorules` table holds the rules.
    pub contract: Name,
    /// Rows above this make the table unusable (the lane stays off).
    pub max_rules: u32,
    /// Lane transactions one account may have in one block.
    pub max_trxs_per_account: u32,
    /// The lane's share of each block and per-transaction CPU cap.
    pub limits: PriorityLaneLimits,
}

/// One row of the `priorules` table, as the contract stores it (`fc::raw`, 48 bytes):
///
/// | Field | Type | Phase 1 meaning |
/// | --- | --- | --- |
/// | `id` | `uint64` | Primary key. |
/// | `actor` | `name` | Reserved for Phase 2. A row with a non-empty actor is ignored. |
/// | `contract` | `name` | Account of the matched action. Required. |
/// | `action` | `name` | Name of the matched action. Required. |
/// | `priority` | `uint64` | Higher goes first. `0` lifts nothing. |
/// | `until_block` | `uint32` | Last block the rule applies to; `0` = no end. |
/// | `flags` | `uint32` | Reserved. A row with any flag set is ignored. |
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PriorityRule {
    pub id: u64,
    pub actor: Name,
    pub contract: Name,
    pub action: Name,
    pub priority: u64,
    pub until_block: u32,
    pub flags: u32,
}

impl PriorityRule {
    /// Decodes one row. Only the exact 48-byte layout is accepted.
    pub fn decode(data: &[u8]) -> Option<Self> {
        let data: &[u8; PRIORITY_RULE_ROW_BYTES] = data.try_into().ok()?;
        let u64_at = |at: usize| {
            let mut b = [0u8; 8];
            b.copy_from_slice(&data[at..at + 8]);
            u64::from_le_bytes(b)
        };
        let u32_at = |at: usize| {
            let mut b = [0u8; 4];
            b.copy_from_slice(&data[at..at + 4]);
            u32::from_le_bytes(b)
        };
        Some(Self {
            id: u64_at(0),
            actor: Name::from_raw(u64_at(8)),
            contract: Name::from_raw(u64_at(16)),
            action: Name::from_raw(u64_at(24)),
            priority: u64_at(32),
            until_block: u32_at(40),
            flags: u32_at(44),
        })
    }

    /// Encodes the row as the contract stores it.
    #[must_use]
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(PRIORITY_RULE_ROW_BYTES);
        out.extend_from_slice(&self.id.to_le_bytes());
        out.extend_from_slice(&self.actor.as_u64().to_le_bytes());
        out.extend_from_slice(&self.contract.as_u64().to_le_bytes());
        out.extend_from_slice(&self.action.as_u64().to_le_bytes());
        out.extend_from_slice(&self.priority.to_le_bytes());
        out.extend_from_slice(&self.until_block.to_le_bytes());
        out.extend_from_slice(&self.flags.to_le_bytes());
        out
    }

    /// `true` iff a Phase 1 node applies this row at all: no actor, no flags, an exact
    /// `(contract, action)` and a priority above zero. Other well-formed rows are ignored, which
    /// can only lift fewer transactions.
    #[must_use]
    pub const fn applies_in_phase1(&self) -> bool {
        self.actor.is_empty()
            && self.flags == 0
            && !self.contract.is_empty()
            && !self.action.is_empty()
            && self.priority > 0
    }
}

/// Why the node could not use the rule table. The lane is off (plain FIFO) while it holds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleTableError {
    /// The table has more rows than `max_rules`.
    TooManyRows { max_rules: u32 },
    /// A row is not exactly [`PRIORITY_RULE_ROW_BYTES`] bytes.
    BadRowSize { primary_key: u64, len: usize },
    /// A row's `id` differs from its primary key.
    IdMismatch { primary_key: u64, id: u64 },
    /// Reading the table failed.
    Read(String),
}

impl fmt::Display for RuleTableError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooManyRows { max_rules } => {
                write!(f, "more than max_rules ({max_rules}) rows")
            }
            Self::BadRowSize { primary_key, len } => write!(
                f,
                "row {primary_key} is {len} bytes, expected {PRIORITY_RULE_ROW_BYTES}"
            ),
            Self::IdMismatch { primary_key, id } => {
                write!(f, "row {primary_key} has id {id}")
            }
            Self::Read(err) => write!(f, "read failed: {err}"),
        }
    }
}

/// The rules table as read from state: rows in primary-key order, and whether more remain
/// past them.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RawRuleTable {
    /// `(primary_key, data)` of each row read.
    pub rows: Vec<(u64, Vec<u8>)>,
    /// The table holds rows past `rows`.
    pub more: bool,
}

/// The rules of one table version, indexed by `(contract, action)`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PriorityRuleSet {
    /// `(priority, until_block)` of the applicable rules of each `(contract, action)`.
    by_action: HashMap<(Name, Name), Vec<(u64, u32)>>,
    rows: usize,
}

impl PriorityRuleSet {
    /// Builds the rule set from `(primary_key, data)` rows. `more` says the table holds rows
    /// past those given, which makes it too large.
    pub fn from_rows<'a>(
        rows: impl IntoIterator<Item = (u64, &'a [u8])>,
        more: bool,
        max_rules: u32,
    ) -> Result<Self, RuleTableError> {
        let mut set = Self::default();
        for (primary_key, data) in rows {
            set.rows += 1;
            if more || set.rows > max_rules as usize {
                return Err(RuleTableError::TooManyRows { max_rules });
            }
            let rule = PriorityRule::decode(data).ok_or(RuleTableError::BadRowSize {
                primary_key,
                len: data.len(),
            })?;
            if rule.id != primary_key {
                return Err(RuleTableError::IdMismatch {
                    primary_key,
                    id: rule.id,
                });
            }
            if rule.applies_in_phase1() {
                set.by_action
                    .entry((rule.contract, rule.action))
                    .or_default()
                    .push((rule.priority, rule.until_block));
            }
        }
        if more {
            return Err(RuleTableError::TooManyRows { max_rules });
        }
        Ok(set)
    }

    /// Rows the table held.
    #[must_use]
    pub const fn rows(&self) -> usize {
        self.rows
    }

    /// `true` iff no row applies: every transaction stays FIFO.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.by_action.is_empty()
    }

    /// Priority the rules give `shape` in block `block_num`: every top-level action must match
    /// a rule in force, and the transaction gets the lowest of its actions' best priorities.
    /// `0` (stays FIFO) for any transaction that does not qualify.
    #[must_use]
    pub fn priority_of(&self, shape: &TrxShape, block_num: u32) -> u64 {
        if !shape.lane_eligible || shape.actions.is_empty() {
            return 0;
        }
        let mut trx_priority = u64::MAX;
        for key in &shape.actions {
            let best = self
                .by_action
                .get(key)
                .into_iter()
                .flatten()
                .filter(|&&(_, until)| until == 0 || block_num <= until)
                .map(|&(priority, _)| priority)
                .max()
                .unwrap_or(0);
            trx_priority = trx_priority.min(best);
            if trx_priority == 0 {
                return 0;
            }
        }
        trx_priority
    }
}

/// What the rules look at in a pending transaction, taken once when it enters the pool. Holds
/// no priority: rules are matched when a block is produced.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrxShape {
    /// `(contract, action)` of each top-level action, in order.
    actions: Box<[(Name, Name)]>,
    /// Every distinct authorizing actor of the top-level actions, sorted.
    authorizers: Box<[Name]>,
    /// No context-free actions, no `delay_sec`, no transaction extensions.
    lane_eligible: bool,
}

impl TrxShape {
    #[must_use]
    pub fn of(trx: &Transaction) -> Self {
        let actions = trx.actions.iter().map(|a| (a.account, a.name)).collect();
        let mut authorizers: Vec<Name> = trx
            .actions
            .iter()
            .flat_map(|a| a.authorization.iter().map(|p| p.actor))
            .collect();
        authorizers.sort_unstable();
        authorizers.dedup();
        Self {
            actions,
            authorizers: authorizers.into_boxed_slice(),
            lane_eligible: trx.context_free_actions.is_empty()
                && trx.header.delay_sec.0 == 0
                && trx.transaction_extensions.is_empty(),
        }
    }

    /// Every distinct authorizing actor of the top-level actions, sorted.
    #[must_use]
    pub fn authorizers(&self) -> &[Name] {
        &self.authorizers
    }
}

/// Effective lane priority of each pending transaction, given in arrival order (`None` for a
/// transaction whose shape is unknown, which stays FIFO).
///
/// A transaction's effective priority is its rule priority, capped by the effective priority
/// of every earlier pending transaction that shares an authorizer with it, so no transaction
/// is put ahead of an earlier one from the same account. An account's transactions past the
/// first `max_trxs_per_account` lifted ones stay FIFO, and so do its later ones.
#[must_use]
pub fn effective_priorities<'a>(
    arrival_order: impl IntoIterator<Item = Option<&'a TrxShape>>,
    rules: &PriorityRuleSet,
    block_num: u32,
    max_trxs_per_account: u32,
) -> Vec<u64> {
    let mut account_floor: HashMap<Name, u64> = HashMap::new();
    let mut account_lifted: HashMap<Name, u32> = HashMap::new();
    let mut out = Vec::new();
    for shape in arrival_order {
        let Some(shape) = shape else {
            out.push(0);
            continue;
        };
        let mut priority = rules.priority_of(shape, block_num);
        for actor in shape.authorizers() {
            if let Some(&floor) = account_floor.get(actor) {
                priority = priority.min(floor);
            }
        }
        if priority > 0
            && shape.authorizers().iter().any(|actor| {
                account_lifted.get(actor).copied().unwrap_or(0) >= max_trxs_per_account
            })
        {
            priority = 0;
        }
        for &actor in shape.authorizers() {
            account_floor.insert(actor, priority);
            if priority > 0 {
                *account_lifted.entry(actor).or_insert(0) += 1;
            }
        }
        out.push(priority);
    }
    out
}

/// The rules the producer currently orders by. Reloaded only after a block ran an action of
/// the rules contract (only that contract can write its table) or the head moved to another
/// fork.
#[derive(Debug)]
pub struct PriorityRuleCache {
    config: PriorityLaneConfig,
    stale: bool,
    rules: Result<PriorityRuleSet, RuleTableError>,
}

impl PriorityRuleCache {
    #[must_use]
    pub fn new(config: PriorityLaneConfig) -> Self {
        Self {
            config,
            stale: true,
            rules: Ok(PriorityRuleSet::default()),
        }
    }

    #[must_use]
    pub const fn config(&self) -> &PriorityLaneConfig {
        &self.config
    }

    /// The table may have changed: reload it before the next produced block.
    pub fn mark_stale(&mut self) {
        self.stale = true;
    }

    /// `true` iff the next [`Self::rules`] call reloads the table.
    #[must_use]
    pub const fn is_stale(&self) -> bool {
        self.stale
    }

    /// The rules to order the next block by, or `None` when the table is unusable (FIFO).
    /// Reloads them first with `read` if the table may have changed. `read` gets `max_rules`
    /// and returns at most that many rows.
    pub fn rules<F>(&mut self, read: F) -> Option<&PriorityRuleSet>
    where
        F: FnOnce(u32) -> Result<RawRuleTable, String>,
    {
        if self.stale {
            let failing_reads = matches!(self.rules, Err(RuleTableError::Read(_)));
            let max_rules = self.config.max_rules;
            self.rules = read(max_rules)
                .map_err(RuleTableError::Read)
                .and_then(|table| {
                    PriorityRuleSet::from_rows(
                        table.rows.iter().map(|(pk, data)| (*pk, data.as_slice())),
                        table.more,
                        max_rules,
                    )
                });
            // A table that could not be read is retried before the next block.
            self.stale = matches!(self.rules, Err(RuleTableError::Read(_)));
            match &self.rules {
                Ok(set) => tracing::info!(
                    contract = %self.config.contract,
                    rows = set.rows(),
                    "PROD   priority lane rules loaded"
                ),
                Err(err @ RuleTableError::Read(_)) => {
                    if !failing_reads {
                        tracing::warn!(
                            contract = %self.config.contract,
                            error = %err,
                            "PROD   priority lane rules unreadable; producing in FIFO order and retrying every block"
                        );
                    }
                }
                Err(err) => tracing::warn!(
                    contract = %self.config.contract,
                    error = %err,
                    "PROD   priority lane rules unusable; producing in FIFO order until the table changes"
                ),
            }
        }
        self.rules.as_ref().ok()
    }
}

#[cfg(test)]
mod tests {
    use std::str::FromStr;

    use antelope_primitives::{Action, PermissionLevel, TransactionHeader, VarUint32};

    use super::*;

    fn n(s: &str) -> Name {
        Name::from_str(s).unwrap()
    }

    fn rule(id: u64, contract: &str, action: &str, priority: u64) -> PriorityRule {
        PriorityRule {
            id,
            actor: Name::EMPTY,
            contract: n(contract),
            action: n(action),
            priority,
            until_block: 0,
            flags: 0,
        }
    }

    fn set_of(rules: &[PriorityRule]) -> PriorityRuleSet {
        let rows: Vec<(u64, Vec<u8>)> = rules.iter().map(|r| (r.id, r.encode())).collect();
        PriorityRuleSet::from_rows(rows.iter().map(|(k, d)| (*k, d.as_slice())), false, 256)
            .unwrap()
    }

    fn trx(actions: &[(&str, &str, &str)]) -> Transaction {
        Transaction {
            header: TransactionHeader {
                expiration: 1,
                ref_block_num: 0,
                ref_block_prefix: 0,
                max_net_usage_words: VarUint32(0),
                max_cpu_usage_ms: 0,
                delay_sec: VarUint32(0),
            },
            context_free_actions: vec![],
            actions: actions
                .iter()
                .map(|(contract, action, actor)| Action {
                    account: n(contract),
                    name: n(action),
                    authorization: vec![PermissionLevel {
                        actor: n(actor),
                        permission: n("active"),
                    }],
                    data: vec![],
                })
                .collect(),
            transaction_extensions: vec![],
        }
    }

    fn shape(actions: &[(&str, &str, &str)]) -> TrxShape {
        TrxShape::of(&trx(actions))
    }

    #[test]
    fn rule_row_round_trips_and_refuses_other_sizes() {
        let r = PriorityRule {
            id: 7,
            actor: n("alice"),
            contract: n("book.alcor"),
            action: n("cancelorder"),
            priority: 1_000,
            until_block: 42,
            flags: 3,
        };
        let bytes = r.encode();
        assert_eq!(bytes.len(), PRIORITY_RULE_ROW_BYTES);
        assert_eq!(PriorityRule::decode(&bytes), Some(r));
        assert_eq!(PriorityRule::decode(&bytes[..47]), None);
        let mut longer = bytes;
        longer.push(0);
        assert_eq!(PriorityRule::decode(&longer), None);
    }

    #[test]
    fn malformed_or_oversized_table_is_unusable() {
        let good = rule(1, "book.alcor", "cancelorder", 10).encode();
        let short = good[..40].to_vec();
        assert_eq!(
            PriorityRuleSet::from_rows([(1, short.as_slice())], false, 8),
            Err(RuleTableError::BadRowSize {
                primary_key: 1,
                len: 40
            })
        );
        assert_eq!(
            PriorityRuleSet::from_rows([(2, good.as_slice())], false, 8),
            Err(RuleTableError::IdMismatch {
                primary_key: 2,
                id: 1
            })
        );
        assert_eq!(
            PriorityRuleSet::from_rows([(1, good.as_slice())], true, 8),
            Err(RuleTableError::TooManyRows { max_rules: 8 })
        );
        let second = rule(2, "book.alcor", "cancelorder", 10).encode();
        assert_eq!(
            PriorityRuleSet::from_rows([(1, good.as_slice()), (2, second.as_slice())], false, 1),
            Err(RuleTableError::TooManyRows { max_rules: 1 })
        );
        assert_eq!(
            PriorityRuleSet::from_rows(std::iter::empty(), true, 8),
            Err(RuleTableError::TooManyRows { max_rules: 8 })
        );
    }

    #[test]
    fn phase1_ignores_actor_flags_wildcards_and_zero_priority() {
        let mut with_actor = rule(1, "book.alcor", "cancelorder", 10);
        with_actor.actor = n("alice");
        let mut with_flags = rule(2, "book.alcor", "cancelorder", 10);
        with_flags.flags = 1;
        let any_action = rule(3, "book.alcor", "", 10);
        let any_contract = rule(4, "", "cancelorder", 10);
        let zero = rule(5, "book.alcor", "cancelorder", 0);
        let set = set_of(&[with_actor, with_flags, any_action, any_contract, zero]);
        assert_eq!(set.rows(), 5);
        assert!(set.is_empty());
        let cancel = shape(&[("book.alcor", "cancelorder", "alice")]);
        assert_eq!(set.priority_of(&cancel, 100), 0);
    }

    #[test]
    fn every_action_must_match_and_the_lowest_best_priority_wins() {
        let set = set_of(&[
            rule(1, "book.alcor", "cancelorder", 10),
            rule(2, "book.alcor", "cancelorder", 30),
            rule(3, "book.alcor", "postonly", 20),
        ]);
        let cancel = shape(&[("book.alcor", "cancelorder", "alice")]);
        assert_eq!(set.priority_of(&cancel, 1), 30);
        let both = shape(&[
            ("book.alcor", "cancelorder", "alice"),
            ("book.alcor", "postonly", "alice"),
        ]);
        assert_eq!(set.priority_of(&both, 1), 20);
        let smuggled = shape(&[
            ("book.alcor", "cancelorder", "alice"),
            ("swap.alcor", "swap", "alice"),
        ]);
        assert_eq!(set.priority_of(&smuggled, 1), 0);
        assert_eq!(set.priority_of(&shape(&[]), 1), 0);
    }

    #[test]
    fn until_block_is_checked_for_the_block_being_produced() {
        let mut timed = rule(1, "book.alcor", "cancelorder", 10);
        timed.until_block = 100;
        let set = set_of(&[timed]);
        let cancel = shape(&[("book.alcor", "cancelorder", "alice")]);
        assert_eq!(set.priority_of(&cancel, 100), 10);
        assert_eq!(set.priority_of(&cancel, 101), 0);
    }

    #[test]
    fn context_free_actions_delay_and_extensions_stay_fifo() {
        let set = set_of(&[rule(1, "book.alcor", "cancelorder", 10)]);
        let plain = trx(&[("book.alcor", "cancelorder", "alice")]);
        assert_eq!(set.priority_of(&TrxShape::of(&plain), 1), 10);

        let mut cfa = plain.clone();
        cfa.context_free_actions = vec![cfa.actions[0].clone()];
        assert_eq!(set.priority_of(&TrxShape::of(&cfa), 1), 0);

        let mut delayed = plain.clone();
        delayed.header.delay_sec = VarUint32(1);
        assert_eq!(set.priority_of(&TrxShape::of(&delayed), 1), 0);

        let mut extended = plain;
        extended.transaction_extensions = vec![antelope_primitives::Extension {
            kind: 1,
            data: vec![],
        }];
        assert_eq!(set.priority_of(&TrxShape::of(&extended), 1), 0);
    }

    #[test]
    fn no_transaction_overtakes_an_earlier_one_of_its_account() {
        let set = set_of(&[
            rule(1, "book.alcor", "cancelorder", 10),
            rule(2, "book.alcor", "postonly", 50),
        ]);
        let plain = shape(&[("eosio.token", "transfer", "alice")]);
        let cancel = shape(&[("book.alcor", "cancelorder", "alice")]);
        let post = shape(&[("book.alcor", "postonly", "alice")]);
        let bob_cancel = shape(&[("book.alcor", "cancelorder", "bob")]);
        // A FIFO transaction holds every later transaction of its account in FIFO.
        assert_eq!(
            effective_priorities(
                [Some(&plain), Some(&cancel), Some(&bob_cancel)],
                &set,
                1,
                16
            ),
            vec![0, 0, 10]
        );
        // A later, higher-priority transaction never passes an earlier lifted one.
        assert_eq!(
            effective_priorities([Some(&cancel), Some(&post)], &set, 1, 16),
            vec![10, 10]
        );
        // A shared authorizer links the accounts.
        let joint = shape(&[
            ("book.alcor", "cancelorder", "alice"),
            ("book.alcor", "cancelorder", "bob"),
        ]);
        assert_eq!(
            effective_priorities([Some(&plain), Some(&joint)], &set, 1, 16),
            vec![0, 0]
        );
        // A transaction of unknown shape stays FIFO but holds nobody.
        assert_eq!(
            effective_priorities([None, Some(&cancel)], &set, 1, 16),
            vec![0, 10]
        );
    }

    #[test]
    fn an_account_lifts_at_most_max_trxs_per_account_per_block() {
        let set = set_of(&[rule(1, "book.alcor", "cancelorder", 10)]);
        let cancel = shape(&[("book.alcor", "cancelorder", "alice")]);
        let bob = shape(&[("book.alcor", "cancelorder", "bob")]);
        assert_eq!(
            effective_priorities(
                [
                    Some(&cancel),
                    Some(&cancel),
                    Some(&bob),
                    Some(&cancel),
                    Some(&bob)
                ],
                &set,
                1,
                2,
            ),
            vec![10, 10, 10, 0, 10]
        );
    }

    #[test]
    fn cache_reloads_only_when_stale_and_falls_back_on_bad_tables() {
        let config = PriorityLaneConfig {
            contract: n("prio.alcor"),
            max_rules: 4,
            max_trxs_per_account: 16,
            limits: PriorityLaneLimits::new(25, 25, 5_000).unwrap(),
        };
        let mut cache = PriorityRuleCache::new(config);
        let good = rule(1, "book.alcor", "cancelorder", 10);
        let mut reads = 0;
        let rows = cache
            .rules(|max| {
                reads += 1;
                assert_eq!(max, 4);
                Ok(RawRuleTable {
                    rows: vec![(1, good.encode())],
                    more: false,
                })
            })
            .map(PriorityRuleSet::rows);
        assert_eq!(rows, Some(1));
        assert!(
            cache
                .rules(|_| -> Result<_, String> { panic!("not stale: no reload") })
                .is_some()
        );
        assert_eq!(reads, 1);

        cache.mark_stale();
        assert!(cache.rules(|_| Err("state read failed".into())).is_none());
        // A failed read is retried before the next block.
        assert!(cache.is_stale());
        assert_eq!(
            cache
                .rules(|_| Ok(RawRuleTable {
                    rows: vec![(1, good.encode())],
                    more: false,
                }))
                .map(PriorityRuleSet::rows),
            Some(1)
        );
        cache.mark_stale();
        assert!(
            cache
                .rules(|_| {
                    Ok(RawRuleTable {
                        rows: vec![(2, vec![0; 3])],
                        more: false,
                    })
                })
                .is_none()
        );
        // A malformed table stays off until the next change.
        assert!(
            cache
                .rules(|_| -> Result<_, String> { panic!("not stale: no reload") })
                .is_none()
        );
        cache.mark_stale();
        assert!(cache.rules(|_| Ok(RawRuleTable::default())).is_some());
    }
}
