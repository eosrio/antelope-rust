# Progress review, 2026-12-02

Scope: the twelve commits from `571cad6` to `5f74573` (55,000 lines, 138 files) and the
uncommitted execution work in the tree that day. Five reviewers each read one lane against
Spring `main` (`e6a99f68b`); none of them built or ran code. The gates were run separately on a
clean export of `5f74573`. Findings marked **(re-checked)** were read again on both sides after
the reviewers reported. The others stand on one reviewer's reading.

## Summary

- **The gates pass.** Format, lint and licence checks are clean, and 177 tests pass in 42
  suites with none ignored.
- **About 60% of each commit's claim holds**, by every reviewer's own estimate. The ports of
  the honest path are correct and often careful. What fails is input an adversary chooses, and
  the word "verified".
- **No differential result against nodeos or eos-vm exists yet.** The harness has a transport
  and a mock worker. Every "verified against" claim rests on a run outside the repository or on
  the code compared with itself.
- **Phase 1 started before the Phase 0.5 sign-off.** The plan and `docs/ARCHITECTURE-RULES.md`
  §5 freeze the cross-layer interfaces first, by a human decision that has not been given.
  Finality, the snapshot writer, the light client and now transaction execution are built on
  interfaces nobody froze.
- **Port and tests land together.** Every feature commit holds `src/` and `tests/` by the same
  author, against lane rule §6. Several tests assert the wrong behaviour as a result (see
  varuint below).

## What holds

- **`finality_core`**: `next`, the two-chain rule, claim monotonicity, the reversible-blocks
  root and the digest packing match Spring. One real fixture (a Telos testnet snapshot section
  plus 16 blocks and 16 QCs from 21 finalizers) is compiled in and cannot be forged.
- **QC and header verification**: weights, strong and weak digests, dual policies, proposer and
  finalizer promotion, producer signatures.
- **K1 recovery and BLS**: the canonical-signature rule, BLS encodings, both domain tags and
  proof of possession, backed by vectors that exist in Spring.
- **Soft floats**: all 92 operations exist (58 float operators plus 34 `env` builtins). The
  delicate routines read statement for statement like Berkeley SoftFloat 3e with the 8086-SSE
  NaN rules. The "fast" divide and square root are SoftFloat's own default path, so the earlier
  restoring loop was the deviation, not this.
- **Snapshot format**: framing, the 25 section names in order, and a typed layout for every
  section. Errors never collapse into "equal".
- **Host functions**: 197 of 197 `env` names and signatures match Spring; 177 are implemented.
- **Execution so far**: database primary and secondary semantics, the RAM constants, the
  ordering of context-free actions, notifications and inline actions, and both action digests.
  One real block with one transfer reproduces its `action_mroot`.
- **The linkage rule is kept.** No crate compiles or links eos-vm or Spring C++.

## Findings that would fork the client

Ordered by how easily an ordinary account reaches them.

| # | Where | What | Spring |
|---|---|---|---|
| 1 | `antelope-primitives/src/codec.rs` `read_varuint32` **(re-checked)** | Errors when the fifth byte continues or the value exceeds 32 bits. The test asserts this | Stops after five bytes and truncates, never errors (`fc/io/raw.hpp`, `unsigned_int` unpack). `signed_int` has no length bound at all |
| 2 | `antelope-crypto/src/ecdsa.rs`, R1 and WebAuthn | `p256` rejects `r ≥ n`, `s = 0`, `s ≥ n` | No range check on `r` (nor on `s` for WebAuthn). An `r` in `[n, p)` takes about 2^32 tries to find |
| 3 | `ecdsa.rs`, WebAuthn `client_json` | Parsed with `serde_json`: rejects trailing bytes, non-UTF-8 and depth over 128; a duplicate `type` key takes the last value | rapidjson state machine over a C string: stops at the first NUL, never validates UTF-8, iterative, first failure wins |
| 4 | `antelope-primitives/src/block.rs`, extensions | Rejects trailing bytes in an extension; accepts empty or duplicate feature lists | Ignores trailing bytes; rejects those lists at unpack |
| 5 | uncommitted `antelope-wasm-frontend/src/rewriter.rs` **(re-checked)** | A contract that exports `__antelope_set_max_depth` makes the rewrite fail on a duplicate export, and the block is rejected. Exporting the three other reserved names makes the engine read the contract's own item | Reserves no export names |
| 6 | uncommitted `antelope-host/src/dispatch.rs` **(re-checked)** | `send_deferred` and `cancel_deferred` trap as unimplemented, with 18 other intrinsics (`alt_bn128_*`, `mod_exp`, `blake2_f`, `sha3`, the ten `bls_*`, packed parameters) | Deferred calls are a no-op once `DISABLE_DEFERRED_TRXS_STAGE_1` is active |
| 7 | uncommitted `antelope-chain/src/native.rs` | Rejects zero-weight keys and accounts in an authority | Accepts them; rejects a first wait of 0 seconds instead |
| 8 | uncommitted `antelope-chain/src/authority.rs` **(skip re-checked)** | `updateauth`, `deleteauth`, `linkauth`, `unlinkauth`, `canceldelay` skip the minimum-permission lookup and the natives only match the actor, so `alice@anyperm` can replace `alice@owner` | Dedicated checks per action in `authorization_manager.cpp` |
| 9 | uncommitted `antelope-chain` | Iterator caches are rebuilt for each notified receiver; `get_sender` is wrong inside notifications; `set_finalizers` caps at 21 | One `apply_context` per action; the cap is 65,536 |
| 10 | uncommitted rewriter and wasmi | Three validators in series (our own, wasmparser, wasmi). wasmparser's limits (1,000 parameters, 7.6 MB bodies) are tighter than Antelope's | One parser with Antelope's limits |
| 11 | `antelope-crypto/src/bls.rs`, `block.rs` | Wire decode checks nothing; verification then rejects infinity and non-subgroup keys | Checks canonical form and the curve at unpack, accepts infinity, no subgroup check. Reachable only through privileged `set_finalizers` |
| 12 | uncommitted `antelope-chain` | CPU and NET limits, the no-authorization check, native handlers for context-free actions and the `deleteauth` linked and children checks are missing | Present |

## Safety and robustness

- **No voting logic exists.** `FinalityEngine` has no implementor and nothing ports
  `decide_vote`. `persist_before_vote` is called only from tests. The light client opens the
  safety store, logs it and drops it, and reports `safety_file_verified: true` for a missing
  file.
- **The safety store would allow an equivocating vote (re-checked).** `validate_monotonicity`
  in `antelope-finality/src/safety.rs` rejects only an earlier timestamp, so the same slot with
  another block id is persisted. Spring requires a strictly later one.
- **Durability holds on Unix only.** On Windows the directory sync is a no-op that returns
  success.
- **A crafted snapshot panics the node.** `FinalityCore::from_parts` does not check that a
  link's target is at or below its source; an `expect` then fires. It is reachable from
  `--snapshot-url`, which accepts plain `http` and pins no hash.
- **The light client cannot follow a fork.** A competing block at a seen height is dropped as a
  duplicate and the next block of the winning branch ends the run. Its `errors` counter is a
  constant 0. It does not check `transaction_mroot`, the action root beyond zero or non-zero,
  or the chain id beyond the peer's own claim.
- **Unbounded allocation.** In apply mode the validator reserves an untrusted element count;
  the state snapshot reader reserves an untrusted row count; RPC bodies are unbounded.
- **The comparator can say "equal" when nodeos would load something else.** It never checks a
  contract section's declared row count against its data, a repeated section overwrites the
  first (nodeos reads the first), a section missing on both sides is equal, and the position of
  a block summary row, which is the TaPoS key, is discarded.

## Claims without evidence in the repository

| Claim | What the repository holds |
|---|---|
| Soft floats "verified against C oracle" **(re-checked)** | No C source, binding, vector generator or CI job. The 90 billion vectors are a table in a document; 99.98% of them are the 2^32 sweep of 21 one-argument 32-bit operations, and the other 71 operations share about 13 million. TestFloat, which the plan names, was not used. CI compares f32 and f64 with the host FPU and f128 with the crate's own f64 code |
| "ANCR conformance harness" | Framing, timeouts and respawn are real. The only worker is a mock that calls the same Rust soft-float crate. No nodeos runner, no fixture corpus. The codec covers 17 of 92 operations. The rules say Protobuf; the code sends JSON |
| eos-vm differential test **(re-checked)** | Returns at once when `ANTELOPE_COMPAT_CPP_BIN` is unset, which is always in CI. The payload it sends does not match the worker's protocol document |
| "Verified on Vaulta and Telos" | No mainnet fixture, log or report, only a table. The two block ids in it do match the public chains |
| "Byte-identical round-trip proof" | The CI test builds its input with the crate's own writer. The real-snapshot runs were manual and nothing reads them in a test. No check that nodeos loads a written file; the "integrity hash" is a SHA-256 of the file, not nodeos's row hash |
| "Bounded-RAM comparator" | 24 bytes per table plus both sides' rows for up to 4 of 256 buckets in the second pass. 113 MiB for 1.2 GiB by the document's own figure; mainnet size is unmeasured |
| "3-mainnet live census" | The result files are not committed. The WAX snapshot is from 2023-09. "All dynamic `memory.grow` sites are forward-only" is not shown: the tool records one preceding instruction and does no dataflow. What is shown is that no site has a negative constant |
| "O(N) finality core" | True of memory. Per-block work is still O(N), so a stall costs O(N²) time, as in Spring. The stall test would pass with plain copying |
| "Spring-exact `fc::raw`" | Covers the types block headers need. R1, WebAuthn, merkle proofs and block headers have no external vectors |

## Rules

- **A native C library reached the node (re-checked).** `antelope-node` builds `reqwest` with
  `native-tls`, which puts `openssl-sys` in the lockfile. The plan allows C only in tests, plus
  MDBX. Use the `rustls` feature.
- **Soft-float provenance is misdescribed.** `provenance.toml` calls the crate clean-room. It
  holds line-by-line translations of BSD-3 SoftFloat, tables included, and of compiler-rt's
  128-bit conversions, with no copyright notice for either.
- **The validator's provenance needs a human ruling.** Its comments say it mirrors eos-vm's
  `parser.hpp` "verbatim" and cite a line number in it, while `provenance.toml` says eos-vm is
  never ported. Reading eos-vm to match behaviour and translating it are different things under
  its licence.
- **`provenance.toml` is behind**: no entries for the block-header sources or the BLS library.
- **Standing documentation rules**: 16 cross-repository PR references remain in `docs/`, and a
  model name remains in one file name under `docs/research/` and in one spike report.

## What to do first

1. **Build the oracle before more ports.** Commit the C SoftFloat differential and the eos-vm
   and nodeos workers, run them in a Linux CI job, and make every test that needs one fail when
   it is absent. Until then each new port adds unverified surface.
2. **Stop Phase 1 at the interface sign-off.** Decide which of the interfaces already written
   are the frozen ones, then separate port and test authorship.
3. **Make decoding as loose and as strict as Spring**, not as a careful Rust author would:
   varuints, strings as bytes, extensions, R1 and WebAuthn scalars and JSON, BLS points. Add
   real mainnet vectors for each.
4. **Remove contract-reachable rewriter state** (reserved exports, the second and third
   validators' limits) and make the missing intrinsics behave as Spring does.
5. **Fix the safety store before any voting code uses it**: strict monotonicity, an honest
   failure on a missing or unreadable file, and a real answer for Windows.
6. **Make the comparator strict**: declared rows against data, no duplicate or missing
   sections, block summary by position; then diff two snapshots that two nodeos processes made
   at one height.
