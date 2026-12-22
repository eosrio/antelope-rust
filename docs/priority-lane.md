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
contract = "prio.rules"        # required: account whose `priorules` table holds the rules
max_rules = 256                # rows allowed in the table, 1..=1000
cpu_share_pct = 25             # lane share of each block's CPU budget, 1..=50
net_share_pct = 25             # lane share of each block's NET limit, 1..=50
max_trx_cpu_us = 5000          # CPU cap of one lane transaction, >= 500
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
Nothing a lane attempt does is final either: only FIFO fails, failure-bills or drops a
transaction (see [Lane budget](#lane-budget)).

**Unusable table.** If the table has more than `max_rules` rows, a row is not exactly 48
bytes, or a row's `id` differs from its primary key, the producer ignores the whole table and
produces in FIFO order until the table changes. A missing table is an empty one: nothing is
lifted.

The read is bounded in bytes: it walks the table in primary-key order, stops at the first row
that is not 48 bytes or at row `max_rules + 1`, and copies only well-formed rows, so it reads
at most `48 * max_rules` bytes of row data. A read that fails in the state store is a local
fault, not a property of the table: the writer stops, as for any other local fault while it
produces.

**Ignored rows.** A well-formed row that a Phase 1 node does not apply (`actor` set, `flags`
set, no `contract` or `action`, `priority` zero) is skipped. Skipping a row can only lift fewer
transactions. A contract can publish Phase 2 rows ahead of time without affecting Phase 1
producers.

## Which transactions are lifted

A pending transaction is lifted in block `N` only if all of these hold:

- It is authorized by at least one account, and has no context-free actions, no `delay_sec`
  and no transaction extensions.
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

1. Start from its rule priority (`0` if not lifted, or if the lane stopped it in an earlier
   block; see below).
2. Cap it by the effective priority of every earlier pending transaction that shares an
   authorizing actor with it. No transaction is put ahead of an earlier one from the same
   account. A FIFO transaction keeps every later transaction of its account in FIFO.
3. If one of its authorizers already has `max_trxs_per_account` lifted transactions for this
   block, it is not lifted, and the cap in step 2 keeps that account's later transactions out
   too.

The block's candidates come in two windows:

- **Lane:** up to 256 lifted transactions, by effective priority, highest first, and by
  arrival within one priority.
- **FIFO:** up to 512 of the other pending transactions, in arrival order, as without the lane.
  Lifted transactions the lane window left out are FIFO candidates too.

The FIFO window is counted apart from the lane, so a lifted backlog of any size never crowds
FIFO transactions out of the block.

A transaction is authorized by every actor of its top-level actions, so a co-signer, such as
an account that pays for another's resources, ties the accounts together: both share one
`max_trxs_per_account` count, a FIFO transaction of either keeps the later lifted
transactions of both in FIFO, and a lane transaction of either that goes back to FIFO takes
the later lane transactions of both with it for the rest of the block (see below). That can
only keep transactions out of the lane, never put one ahead of FIFO by mistake, and it lasts
one block. A resource provider that co-signs for many users therefore gets one account's share
of the lane for all of them, and one slow or failing co-signed transaction sends the rest of
them to FIFO in that block. The co-signer pays for an undone lane attempt as it pays for any
other attempt of the transactions it signs (see below).

## Lane budget

While the producer works through the lane:

- The lane may use `cpu_share_pct` of the block's CPU budget and `net_share_pct` of the
  block's NET limit. If the block starts late, the CPU share is taken of the time left to the
  production deadline instead, when that is less. The rest of the block, at least half, is the
  **FIFO floor**.
- A lane transaction runs only if the lane still has a whole `max_trx_cpu_us` of CPU left and
  room for the transaction's NET. It runs under `max_trx_cpu_us` as a block-side limit, in
  addition to every limit it has in FIFO.
- The lane pays for every attempt: billed CPU for an included transaction, elapsed time for an
  undone one. A lane full of failing transactions spends its budget as fast as one full of good
  ones.

A lane transaction leaves the lane in one of two ways:

- **Included.** Its receipt is in the block.
- **Demoted to FIFO.** Everything else. Its changes are undone, and it goes back among the FIFO
  candidates at its arrival position and is tried again in this block under the plain FIFO
  limits, where FIFO alone decides whether it is included, fails, is failure-billed or is
  dropped. The lane never fails, failure-bills or drops a transaction itself.

A lane attempt can fail where the same transaction succeeds in FIFO: it runs ahead of earlier
FIFO transactions, and it may depend on one of them. With kept pending writes
(`speculative_pending_writes` inside a production window, or `read_mode = "speculative"`), the
pool admits a transaction on top of every earlier pending one, in arrival order. So when
account C creates some state and account N, a moment later, sends a lifted transaction that
needs it, the lane runs N first and N fails. Demoted, N runs again after C and is included,
exactly as without the lane.

Why it was demoted decides what happens next:

| The lane attempt | Charged to its accounts | Lifted again |
| --- | --- | --- |
| failed (assertion, missing authority, missing state, ...) | yes | never |
| was stopped by `max_trx_cpu_us` | yes | never |
| was not made: the transaction needs more NET than the whole lane share | no | never |
| was not made: the lane's CPU or NET left in this block is too small | no | yes |
| was not made: an earlier lane transaction of one of its accounts was demoted | no | yes |
| was stopped by the block (production deadline, block CPU, a wait for the compiler) | no | yes |

"Charged" means the attempt's elapsed time goes to the subjective CPU bill of the accounts the
node bills for the transaction, like a failed transaction's, but no failure is counted, so it
never adds to `subjective_account_max_failures`. The charge is made once the block has run
every candidate, so it never shrinks the CPU the transaction gets when FIFO runs it again in
the same block. The node charges only where it bills
subjective CPU for the transaction's origin (`disable-subjective-api-billing` and
`disable-subjective-p2p-billing`, both on by default, as in Spring); then the bound is the one
undone attempt each transaction gets. A transaction that can never be lifted again stays in
FIFO in every later block. A transaction too large for the lane or too slow for
`max_trx_cpu_us` therefore lands where it would have without the lane and cannot block the
lane for others.

Once a transaction is demoted, every later lane transaction sharing an authorizer with it is
demoted too, so the lane never runs an account's transaction ahead of its earlier one. Lane
transactions of other accounts carry on.

The lane's NET is checked before a transaction runs, against the transaction's size, and
charged after, by its billed NET. The lane can go over its NET share by the difference for one
transaction.

If `max_trx_cpu_us` is more than `cpu_share_pct` of the block's CPU budget, the lane can take
nothing: `antelope_priority_lane_trxs_total{outcome="demoted"}` grows while
`{outcome="included"}` stays put, and blocks look like FIFO blocks.

Transactions put back into the pool when their block is popped by a fork switch queue again
as new arrivals, as without the lane, so their order relative to newer transactions of the
same account is not kept.

**Speculative blocks.** Between its own blocks, the node runs pending transactions in a
speculative block, and rebuilds it from the pool in arrival order. The lane does not change
that: only the block this producer signs is ordered by the lane. A rule a transaction wrote
only speculatively is never read, because the producer drops the speculative block before it
reads the rules for the block it produces. With kept pending writes the pool admits a
transaction in arrival order on top of earlier ones while the lane runs it earlier; a lane
attempt that fails because of that is demoted, as above.

**Without the section.** A producer without `[producer.priority_lane]` runs none of this: it
takes its candidates and drops the speculative block in the same order as before the lane
existed, and `/api/snapshot` has no `priority_lane` field.

## Reloading the rules

Only the contract can write its own table, so the table can change only through an action the
contract receives. The producer reloads the rules before it produces a block if, since the last
load, an applied or produced block ran an action with that contract as receiver, or the head
moved to another fork. That covers top-level actions, inline actions and notifications alike.
A block that only notified the contract, without touching the table, also counts: that costs
one read of at most `max_rules` rows. Deferred transactions cannot run on a chain with
`DISABLE_DEFERRED_TRXS_STAGE_1` active, and on one without it a deferred transaction's actions
are seen like any other. The producer also loads the rules once at startup. Otherwise the
loaded rules are reused.

The rules in force for a block (`until_block` checked) are worked out once per produced block,
as the best priority of each `(contract, action)`, so matching a transaction costs one lookup
per top-level action.

## Observability

- Log at startup: `PROD   priority lane enabled`, with the configuration.
- Log on every reload: `PROD   priority lane rules loaded` with the row count, or
  `PROD   priority lane rules unusable` with the reason (warning).
- Per produced block with a lane, at `debug`: `PROD   priority lane` with candidates, included,
  demoted, deferred, stopped (never lifted again), CPU and NET used and budgeted.
- `/api/snapshot`: a `priority_lane` object with the counters below, once the producer has
  produced a block with the lane configured; absent on a node without the lane.
- Prometheus, once the lane is on:

| Metric | Type | Meaning |
| --- | --- | --- |
| `antelope_priority_lane_rules` | gauge | Rows of the table at the last produced block; `-1` while it is unusable. |
| `antelope_priority_lane_blocks_total` | counter | Produced blocks with a non-empty lane. |
| `antelope_priority_lane_trxs_total{outcome}` | counter | Lane transactions `included` from the lane, `demoted` to FIFO, or `deferred`: turned away by the block's own checks (block CPU spent, production deadline, failure throttle) before the lane looked at them, as they would be in FIFO. |
| `antelope_priority_lane_stopped_total` | counter | Lane transactions never lifted again: their attempt failed or hit `max_trx_cpu_us`, or they need more NET than the whole lane share. |
| `antelope_priority_lane_cpu_us_total` | counter | CPU the lane used, undone attempts included. |

## Threats and mitigations

| Threat | Mitigation |
| --- | --- |
| A compromised rules contract reorders every producer | Opt-in per producer in node config. The contract is the producer's own choice. |
| A rule used to censor or bury transactions | Priorities are unsigned and only lift. Unlifted transactions keep FIFO order behind the lane. Nothing in the lane fails, failure-bills or drops a transaction: every undone lane attempt goes back to FIFO, which decides. When subjective billing is enabled for the transaction's origin, a lane attempt that fails or hits `max_trx_cpu_us` still records a decaying subjective CPU charge (0 failures) once the block finishes, even if FIFO includes the transaction in the same block. |
| A lifted transaction that depends on an earlier FIFO transaction of another account (kept pending writes admit it on top of that one) | Its failure in the lane is undone, and it runs again in FIFO after the transaction it needs. |
| A hostile or compromised rules contract lifts actions that change state ahead of earlier FIFO transactions, so those fail (front-running) | Not prevented: this is what reordering is. Only producers that name the contract are affected, and only within the lane shares, `max_trxs_per_account` and the rules' exact `(contract, action)` matches. A producer should name only a rules contract it trusts, and rules only for actions it understands. The FIFO transactions that then fail do so in FIFO, under the normal rules, as after any earlier state change. |
| Smuggling an expensive action next to a cheap lifted one | Every top-level action must match. Unauthorized transactions, context-free actions, `delay_sec` and extensions are never lifted. |
| Expensive inline actions or notifications | `max_trx_cpu_us` (at least 500 µs) per lane transaction, as a block-side limit: running past it undoes the transaction, charges the elapsed time to the lane and to its accounts, and sends it to FIFO for good. |
| Locking the lane with a transaction it can never take (too much NET or CPU) | Such a transaction is demoted to FIFO at its arrival position; the lane goes on with the next account's transactions. Nothing holds the lane across blocks. |
| Flooding the lane with failing or slow transactions, block after block, for free | Every undone attempt is charged to the lane budget, and a failed or capped one also to its accounts' subjective CPU (where the node bills that origin). Such a transaction is never lifted again, so each one gets one lane attempt; its FIFO run is billed as without the lane. |
| One slow transaction of a shared co-signer demotes the co-signer's other lane transactions | Lasts the rest of one block only; they still run in FIFO in that block. Only the demoted transaction is barred from the lane later. |
| One account taking the whole lane | `max_trxs_per_account` per block. |
| Jumping one's own earlier transaction | Effective priority is capped by every earlier transaction of the same account. Once a transaction is demoted, the account's later lane transactions are demoted too. |
| Starving FIFO | Lane shares are at most 50% of CPU and of NET. FIFO candidates are offered in their own window of 512, apart from the lane's 256, so no lifted backlog takes their place. |
| Late block start | The lane CPU share is also bounded by the time left to the production deadline. |
| Stale rules | `until_block` is checked for the block being produced. Rules are reloaded after any action the contract receives or a fork switch, and read with the speculative block dropped. |
| A broken or huge table | `max_rules`, an exact row layout, and a read bounded in bytes that stops at the first bad row. Anything else turns the lane off (FIFO) until the table changes. A failing state read stops the writer as a local fault. |

## Phase 2 (not in this release)

- **`actor` matching.** A row with an actor lifts that account's transactions, for example the
  winner of a priority auction run by a chain's system contract. The table format already has
  the field. Phase 1 nodes ignore such rows.
- **Tips.** A rule flag that takes the priority from the transaction's first action data
  (payer and amount). Since the transaction is atomic, a failed trade refunds the tip too.
  `flags` is reserved for this.
