# Producer Priority Lane (Phase 1)

A producer can opt in to order the blocks it produces by rules that a contract publishes in a
table. The transactions the rules lift go to the front of the block, in a lane with its own
CPU and NET budget. The rest of the block keeps FIFO order.

The node knows no economics. It reads ready-made priorities from one table. Free cancels, an
auction, a subscription or staking scheme: each chain writes that logic in its own contract
and the node only reads the result.

## What it is not

- **Not consensus.** Validators never see the lane. A block produced with it applies on every
  node exactly like a block produced without it. There is no protocol feature, no hard fork,
  and nothing to activate.
- **Not admission.** The lane changes only the order in which this producer tries its pending
  transactions when it produces a block. Speculative execution, P2P relay, `push_transaction`
  and `/v1/chain/*` reads do not change, and neither do nodes that do not produce.
- **Not a chain setting.** It is node configuration. Each producer turns it on for itself, and
  names the contract it trusts. A contract key compromise cannot reorder blocks of a producer
  that did not opt in.

## Enabling

```toml
[producer.priority_lane]
contract = "prio.alcor"        # required: account whose `priorules` table holds the rules
max_rules = 256                # rows allowed in the table, 1..=1000
cpu_share_pct = 25             # lane share of each block's CPU budget, 1..=50
net_share_pct = 25             # lane share of each block's NET limit, 1..=50
max_trx_cpu_us = 5000          # CPU cap of one lane transaction, >= 1
max_trxs_per_account = 16      # lane transactions one account may have in one block, >= 1
```

The section's presence turns the lane on. Without it the producer is plain FIFO, as before.
Every key but `contract` is optional and shows its default above.

## The rule table

The node reads table `priorules` of `contract`, scope `contract`, at the head it produces on.
Each row is 48 bytes (`fc::raw`, little-endian):

| Field | Type | Phase 1 meaning |
| --- | --- | --- |
| `id` | `uint64` | Primary key. Must equal the row's primary key. |
| `actor` | `name` | Reserved for Phase 2. A row with a non-empty actor is ignored. |
| `contract` | `name` | Account of the matched action. A row without one is ignored. |
| `action` | `name` | Name of the matched action. A row without one is ignored. |
| `priority` | `uint64` | Higher goes first. A row with `0` is ignored. |
| `until_block` | `uint32` | Last block the rule applies to; `0` means no end. |
| `flags` | `uint32` | Reserved. A row with any flag set is ignored. |

As a contract struct:

```cpp
struct [[eosio::table("priorules")]] priority_rule {
   uint64_t    id;
   eosio::name actor;        // Phase 1: must be empty
   eosio::name contract;
   eosio::name action;
   uint64_t    priority;
   uint32_t    until_block;  // 0 = no end
   uint32_t    flags;        // Phase 1: must be 0
   uint64_t primary_key() const { return id; }
};
```

Priorities are unsigned, so a rule can only lift a transaction, never push one back.

**Unusable table.** If the table has more than `max_rules` rows, a row is not exactly 48
bytes, a row's `id` differs from its primary key, or the read fails, the producer ignores the
whole table and produces in FIFO order until the table changes. A missing table is an empty
one: nothing is lifted.

**Ignored rows.** A well-formed row that a Phase 1 node does not apply (`actor` set, `flags`
set, no `contract` or `action`, `priority` zero) is skipped. Skipping a row can only lift fewer
transactions. A contract can publish Phase 2 rows ahead of time without affecting Phase 1
producers.

## Which transactions are lifted

A pending transaction is lifted in block `N` only if all of these hold:

- It has no context-free actions, no `delay_sec` and no transaction extensions.
- **Every** top-level action matches an applied rule for `(contract, action)` with
  `until_block == 0` or `N <= until_block`. One unmatched action keeps the whole transaction
  FIFO, so a cancel cannot carry a swap into the lane.
- Its rule priority is the lowest of its actions' best matching priorities, and is above `0`.

Rules are matched when the block is produced, for the block being produced. Nothing is cached
from the time the transaction arrived, except the list of its actions and authorizers. Only
transactions in the pending pool are candidates, and the pool admits a transaction only after
it has executed speculatively with its signatures and authorization checked.

Inline actions and notifications cannot be known before execution. The per-transaction CPU cap
below bounds what they can cost the lane.

## Order

Each pending transaction gets an **effective priority**, computed over the pool in arrival
order:

1. Start from its rule priority (`0` if not lifted).
2. Cap it by the effective priority of every earlier pending transaction that shares an
   authorizing actor with it. No transaction is put ahead of an earlier one from the same
   account. A FIFO transaction keeps every later transaction of its account in FIFO.
3. If one of its authorizers already has `max_trxs_per_account` lifted transactions for this
   block, it is not lifted, and the cap in step 2 keeps that account's later transactions out
   too.

Candidates are sorted by effective priority, highest first, and by arrival within one
priority. Lifted transactions form the lane at the front, and the rest follow in arrival
order. A block takes at most 512 candidates, as without the lane.

## Lane budget

While the producer works through the lane:

- The lane may use `cpu_share_pct` of the block's CPU budget and `net_share_pct` of the
  block's NET limit. The rest of the block, at least half, is the **FIFO floor**.
- A lane transaction starts only if the lane still has `max_trx_cpu_us` of CPU left and room
  for the transaction's NET. It runs under `max_trx_cpu_us`, and running past it fails the
  transaction, like running past `max_transaction_time`: it is billed and dropped. So the cap,
  not what is left of the lane, is what stops a lane transaction.
- The lane pays for every attempt: billed CPU for an included transaction, elapsed time for one
  that failed or was deferred. A lane full of failing transactions closes as fast as one full of
  good ones. Failed lane transactions are also charged normal subjective failure billing.
- The first lane transaction left for a later block **closes the lane**, whether the lane
  could not take it or it ran out of block CPU or time. It and every later lane transaction
  are deferred, not dropped: they stay pending and are tried again at the head of the next
  block's lane. No later lane transaction, smaller or of another account, goes ahead of it.
  Then the FIFO candidates fill the block.

The lane's NET is checked before a transaction runs, against the transaction's size, and
charged after, by its billed NET. The lane can go over its NET share by the difference for one
transaction.

If `max_trx_cpu_us` is more than `cpu_share_pct` of the block's CPU budget, the lane can take
nothing. `antelope_priority_lane_trxs_total{outcome="deferred"}` grows while
`{outcome="included"}` stays put.

A lane transaction deferred this way can end up behind a later FIFO transaction of its own
account included in the same block. That only delays the account's own transaction. The same
can happen in FIFO order when a transaction does not fit the block's remaining CPU.
Transactions put back into the pool when their block is popped by a fork switch queue again
as new arrivals, as without the lane, so their order relative to newer transactions of the
same account is not kept.

## Reloading the rules

Only the contract can write its own table, so the table can change only through an action the
contract receives. The producer reloads the rules before it produces a block if, since the last
load, an applied or produced block ran an action with that contract as receiver, or the head
moved to another fork. A block that only notified the contract, without touching the table,
also counts: that costs one read of at most `max_rules` rows. The producer also loads the
rules once at startup. Otherwise the loaded rules are reused.

The rules are read at head, with the speculative pending block dropped first, as producing the
block drops it anyway. A rule that a pending transaction only ran speculatively is never used.
A table that cannot be read at all is read again before the next block. Until it can be read,
blocks are produced in FIFO order.

## Observability

- Log at startup: `PROD   priority lane enabled`, with the configuration.
- Log on every reload: `PROD   priority lane rules loaded` with the row count, or
  `PROD   priority lane rules unusable` with the reason (warning). A table that cannot be read
  logs `PROD   priority lane rules unreadable` once, not on every retry.
- Per produced block with a lane, at `debug`: `PROD   priority lane` with candidates, included,
  failed, deferred, CPU and NET used and budgeted.
- Prometheus, once the lane is on:

| Metric | Type | Meaning |
| --- | --- | --- |
| `antelope_priority_lane_rules` | gauge | Rows of the table at the last produced block; `-1` while it is unusable. |
| `antelope_priority_lane_blocks_total` | counter | Produced blocks with a non-empty lane. |
| `antelope_priority_lane_trxs_total{outcome}` | counter | Lane transactions `included`, `failed` or `deferred`. A lane transaction the block's own checks turn away first (block CPU spent, production deadline, failure throttle) is not counted. |
| `antelope_priority_lane_cpu_us_total` | counter | CPU the lane used, failed and deferred attempts included. |

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| A compromised rules contract reorders every producer | Opt-in per producer in node config. The contract is the producer's own choice. |
| A rule used to censor or bury transactions | Priorities are unsigned and only lift. Unlifted transactions keep FIFO order behind the lane. |
| Smuggling an expensive action next to a cheap lifted one | Every top-level action must match. Context-free actions, `delay_sec` and extensions are never lifted. |
| Expensive inline actions or notifications | `max_trx_cpu_us` per lane transaction, and a lane transaction starts only with a whole `max_trx_cpu_us` of lane CPU left, so running long always fails it, billed, instead of deferring it for free. |
| Flooding the lane with failing transactions | Failed and deferred attempts are charged to the lane, which closes. Normal subjective failure billing applies. |
| One account taking the whole lane | `max_trxs_per_account` per block. |
| Jumping one's own earlier transaction | Effective priority is capped by every earlier transaction of the same account. The first deferred lane transaction closes the lane, so no later one runs ahead of it. |
| Starving FIFO | Lane shares are at most 50% of CPU and of NET. The rest of the block is FIFO. |
| Stale rules | `until_block` is checked for the block being produced. Rules are reloaded after any action of the contract or a fork switch, and read with the speculative block dropped. |
| A broken or huge table | `max_rules` and an exact row layout. Anything else turns the lane off (FIFO) until the table changes. |

## Phase 2 (not in this release)

- **`actor` matching.** A row with an actor lifts that account's transactions, for example the
  winner of a priority auction run by a chain's system contract. The table format already has
  the field. Phase 1 nodes ignore such rows.
- **Tips.** A rule flag that takes the priority from the transaction's first action data
  (payer and amount). Since the transaction is atomic, a failed trade refunds the tip too.
  `flags` is reserved for this.
