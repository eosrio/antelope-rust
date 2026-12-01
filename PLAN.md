# Antelope in Rust: plan for a second node implementation

Draft for peer review, 2026-12-01

Recommendation: build a second Antelope node in Rust in stages, starting with a replay harness and a small set of WASM runtime experiments, and port the C++ with nodeos as the oracle at every step. This is a draft for peer review; nothing in it has been started. A first review on 2026-12-01 checked the draft against the Spring source. Its corrections are folded in and summarised near the end.

- **Scope.** Consensus-equivalent from a snapshot forward, on chains that have activated Savanna. Contracts and the contract toolchain are untouched.
- **WASM runtime.** Our own front end holds the consensus rules: validator, module rewriter, soft floats. Engines are replaceable behind it: an interpreter first, then a baseline compiler, then a background optimizing tier. Execution rules are a named profile per contract; the first release ships the legacy profile only.
- **Verification.** Recorded chain data is the oracle: finality roots, state-history traces and deltas, and full snapshot comparison. State history alone does not cover all of state. Part of the reader code exists.
- **Agents.** Work is cut into packages that each carry a machine-run check, with porting and testing kept in separate lanes. People freeze the core interfaces before the work fans out.
- **Settled by the first review, subject to confirmation.** Port from Spring's MIT main branch, and never link eos-vm into the Rust build. The decisions still open are under Questions for reviewers.

## Goals and non-goals

The goal is a second, independent Antelope node in Rust that follows a live chain and agrees with nodeos on every block. It is built so that protocol changes are data and modules, not edits scattered through one code base.

**Goals**

- Consensus-equivalent with nodeos from a snapshot forward, proven by replay against recorded chain data.
- Chain parameters as data: block interval, epoch, blocks per round, limits and the set of enabled key types come from a chain spec, not from compile-time constants.
- Protocol rules grouped by protocol feature, so old and new rules coexist as explicit versions.
- Few native dependencies: no pinned LLVM, no Boost, one toolchain. Builds on Linux x86-64 and aarch64 at least.
- A conformance suite that both clients can run, which becomes the working specification.
- Contracts, the contract toolchain and ABIs stay as they are. The WebAssembly host interface is the fixed boundary.

**Non-goals**

- Replay from genesis, and legacy consensus. Retired behaviour (consensus before Savanna, deferred transactions, old runtime quirks) stays with the C++ node. A chain that has not activated Savanna is out of scope until it does; on 2026-12-01 that is WAX, XPR, Libre and FIO. Starting a new chain from a genesis file is in scope, because test networks need it.
- Changing consensus rules as part of the port. Protocol improvements come after equivalence, through the same feature mechanism.
- Replacing nodeos in production in the early phases. Block production comes last.
- A new virtual machine or contract language. The runtime is built pluggable so that one can be added later. The first release ships the legacy execution profile only.

## Starting point

The C++ node is over 100,000 lines in the components listed below, without its submodules. About 38,000 lines of Rust in the crates listed below already cover its periphery (46,000 across all thirteen hyperion-tools crates). The part that computes chain state does not exist in Rust yet.

**The C++ node.** Line counts from a tree based on Spring v1.2.2 (.cpp, .hpp, .h). Submodules are excluded (eos-vm, BLS, SoftFloat, Boost). chainbase is in the tree as libraries/chaindb, about 4,900 lines, and was also left out. The test count is from a downstream fork; the first review counted 1,251 test cases on upstream main.

| Component | Lines | Notes |
| --- | --- | --- |
| `libraries/chain` | 51,000 | of which `controller` 7,000 and the WebAssembly glue 10,200 |
| `libraries/libfc` | 26,500 | serialization, crypto wrappers, logging |
| `plugins/chain_plugin` | 8,000 | chain API |
| `plugins/net_plugin` | 7,200 | P2P |
| `plugins/producer_plugin` | 4,900 | block production |
| State history (library and plugin) | 3,600 |  |
| `unittests` | 94,300 | 1,266 test cases |

**Rust that exists.** hyperion-tools is MIT licensed. rs-abieos declares MIT in its package file but has no licence file at its root; one should be added.

| Code | Lines | What it covers |
| --- | --- | --- |
| `rs_abieos` | 4,900 | ABI codec in pure Rust (the count is the Rust backend alone; about 6,200 lines across the crate's source); the C++ library is kept as an opt-in oracle, with differential tests and fuzz targets |
| `hyperion-tools` `core` | 12,200 | Block-log and state-history log readers, block and header decoding, state-history protocol codec, nodeos-compatible block API output |
| `hyperion-tools` `ship-archive` | 7,300 | Serves state history over WebSocket as a Spring node does |
| `hyperion-tools` `log-repair` | 8,500 | Block and state-history log formats with integrity checks |
| `hyperion-tools` `snapshot-load` | 5,100 | Reads portable snapshots: accounts, permissions, contract tables |
| P2P client (in-house tool) | not counted | Handshake, verified block-range fetch |

**Gaps in the existing Rust.** These crates were written as read paths for an indexer. The snapshot reader handles 7 of the 25 state sections. The state-history delta decoder handles the first format version and one table. Block extensions are carried as raw bytes, so finality data is not decoded yet. Nothing writes consensus bytes: byte-exact serialization for hashing and signing is new work. The section and table counts are the first review's.

## What must match exactly

Two nodes agree only if they produce the same bytes for everything a block commits to, and the same accept-or-reject decision for every transaction. Speed, storage layout and node policy are free.

| Surface | What has to be identical |
| --- | --- |
| Blocks and transactions | Serialization, ids, signature digests, the transaction merkle root, and on Savanna blocks the finality root, which commits to the action roots of earlier blocks |
| Action receipts | Global, receiver, authorization, code and ABI sequence numbers and the action digest (return values included). They feed the action merkle root, so every block is checked through them |
| Contract code | Which modules setcode accepts, and every result, trap and limit during execution |
| Host functions | 197 functions that contracts can call, plus 58 internal soft-float operations. Each one's results and failure conditions, including table iteration order and secondary indexes keyed by floats |
| Cryptography | Which signatures and keys are accepted for each key type, and the exact encodings of BLS keys and signatures |
| Decoding | Where nodeos accepts input that a strict decoder would reject, the Rust decoder must accept it too |
| RAM accounting | Bytes billed per row and per object. RAM limits fail transactions, so the arithmetic is consensus |
| Resource limits | The integer arithmetic of the elastic limits and usage windows, including where it rounds up or down, and the checks on billed CPU and NET |
| Authorization | Permission satisfaction, delays, linked actions |
| Protocol features | Activation rules and feature digests |
| Finality | Quorum certificate verification, the finality core rules, finalizer and proposer policy changes |
| System actions | Special cases such as a failing onblock action, and the raw bytes stored by setabi |
| Interchange formats | Portable snapshots, P2P messages, state-history output |

The cryptography, decoding and system-action rows come from the first review and have not been re-read in source for this draft.

Free to differ: measured CPU time (the producer bills it and validators do not re-measure), speculative execution and producer policy, the state database's on-disk format, logging.

**The trap in this list.** Block headers commit to transactions and action receipts, not to state. Two nodes can hold different table contents and still agree on blocks until a later action reads the difference. Agreement on block ids is therefore not enough: the plan needs an oracle for state as well (see Verification).

## WASM runtime: what Antelope requires

Antelope's runtime rules differ from the WebAssembly specification in ways that rule out using any stock engine unmodified. These are read from the Spring source (`libraries/chain/webassembly/`), not from documentation.

**Floats are software floats.** Every float opcode is lowered to a call into Berkeley SoftFloat: 58 internal functions (\_eosio\_f32\_add, \_eosio\_f64\_trunc\_i64u and so on). Results follow SoftFloat's rules, including NaN payloads, not the host CPU and not the canonical NaN most engines offer. Antelope's own wrappers add a quirk: min and max return a NaN operand unchanged, signalling NaNs included, where SoftFloat itself would quiet it. The review found the same in ceil, floor, trunc and nearest. It also found that the rounding mode is never changed and the exception flags are never read, so each operation is a pure function of its inputs. Contracts also import compiler builtins for 128-bit integers and for 128-bit floats (\_\_addtf3, \_\_floatsitf), again in SoftFloat.

**The parser accepts some modules the specification rejects, and the rules differ between deployment and execution.** eos-vm has four relaxations: code after a function's end, u32 limit flags, an invalid empty local set, and a zero block type. On a chain where configurable WASM limits are active, which the review says covers every Savanna chain, setcode validates with none of them. Execution still allows three of them (all but code after a function's end), so that contracts deployed before that upgrade keep running. Exported mutable globals are allowed in both. An earlier version of this draft described only the older rule, where setcode allowed all four. A stock validator is wrong in both directions: it rejects modules nodeos accepts, and it accepts post-MVP features nodeos rejects.

**Limits are consensus parameters**, held in chain state (`wasm_config`) and changeable by governance:

| Limit | Default |
| --- | --- |
| Linear memory | 528 pages (33 MiB) |
| Call depth | 251 frames |
| Module size, code size | 20 MiB each |
| Function local bytes | 8,192 |
| Mutable global bytes | 1,024 |
| Table elements | 1,024 |
| Section elements | 8,192 |
| Initial memory data | 64 KiB |
| Nested structures | 1,024 |
| Symbol bytes | 8,192 |

**Call depth is counted in frames.** Each WebAssembly function entry counts one frame, and so does each call to a host function. The internal soft-float calls do not count. The limit is read from chain state at each execution, so it cannot be compiled into cached code. Spring's tests pin all three rules. Engines normally limit the native stack in bytes, which varies with compiler and version, so it cannot stand in for this limit.

**memory.grow can shrink memory.** Antelope treats the operand as signed: a negative value releases pages, pages grown again read as zero, and access to a released page traps. Spring has a test for it (negative\_memory\_grow). No stock engine lets linear memory shrink, so this needs its own handling (see the recommended design). Whether any deployed contract does it is not known yet.

**Two limits mean something other than their names.** By the review's reading of eos-vm, the code size limit applies to each function body, not to the module's total code, and function local bytes counts locals plus the deepest operand stack, without parameters.

**Entry point and imports.** A contract exports `apply(i64, i64, i64)`. Imports must come from module `env` and be on the intrinsic whitelist, which grows with protocol features.

**No gas.** Execution is bounded by a wall-clock deadline: a timer fires and the running contract is interrupted. Host functions also check the deadline. The runtime therefore needs cheap asynchronous interruption, not instruction counting.

**Three runtimes exist today.** The eos-vm interpreter, the eos-vm single-pass JIT (x86-64), and eos-vm-oc, an LLVM-based optimizing tier derived from WAVM with out-of-process compilation and an on-disk code cache. All three must agree, which is already an internal conformance problem the C++ node solves. They do not agree everywhere: the review found two cases at the depth limit where eos-vm-oc lets a call through that the other two reject (eosio\_exit, and memcpy with a small constant size). The Rust node follows the interpreter and the JIT, and cases like these become test vectors.

## WASM runtime: state of the art

No current engine meets Antelope's rules out of the box, but the pieces exist: a maintained baseline compiler now proven on a major chain, a mature interpreter, and a standard way to add custom limits by rewriting modules. Findings are from a web survey on 2026-12-01; versions and advisories should be re-checked before the design is fixed.

**Engines hosted in Rust**

| Engine | Tiers | Fits | Does not fit |
| --- | --- | --- | --- |
| Wasmtime 51 | Winch (single-pass baseline), Cranelift (optimizing), Pulley (interpreter) | x86-64 and aarch64; cheap deadline interruption by epochs; ahead-of-time compilation | Stack limit in bytes only; no soft-float mode; NaN handling is canonicalization; memory cannot shrink; compiled artifacts tied to one version; static musl targets are tier 3 |
| wasmi 2.0.4 | Interpreter | Frame-count recursion limit; a switch for every post-MVP feature; no JIT attack surface | 5 to 10 times slower than optimizing compilers; fuel only, no epochs; floats run on the host; memory cannot shrink; version 2.0 (September 2026) replaced the executor, so earlier audits do not cover it |
| Wasmer 7.5 | Singlepass, Cranelift, LLVM | Singlepass is fast to compile | Singlepass has been under the Business Source License since version 6.0; 24 advisories in October and November 2026 by the review's count, many of them Singlepass miscompiles, one with native code execution shown on a chain |

**What other chains run**

| Chain | Engine | How execution is bounded | Floats |
| --- | --- | --- | --- |
| [NEAR](https://blog.nearone.org/research/2026/07/01/replacing-nears-contract-vm-with-wasmtime.html) (since mid-2026) | Wasmtime with Winch | Gas and stack limits injected into the module | NaN canonicalization |
| [Polkadot](https://github.com/paritytech/polkadot-sdk/blob/master/substrate/client/executor/wasmtime/src/runtime.rs) runtime | Wasmtime with Cranelift, compiled in a separate sandboxed process | Injected stack-depth metering | NaN canonicalization |
| [Stellar Soroban](https://github.com/stellar/rs-soroban-env/blob/main/soroban-env-host/src/budget/wasmi_helper.rs) | A wasmi fork | Fuel | Disabled |
| [Internet Computer](https://github.com/dfinity/ic/blob/master/rs/embedders/src/wasm_utils/validation.rs) | Wasmtime with Cranelift, optimization off | Injected instruction counter | NaN canonicalization |
| CosmWasm | Wasmer Singlepass | Metering middleware (not re-verified) | Not checked |

**What this tells us**

- **NEAR's move is the most relevant evidence.** It replaced a forked engine with Wasmtime and Winch for the same reasons this plan exists: maintenance cost and missed upstream fixes. Shadow execution against mainnet was how it proved the change.
- **Optimizing compilers can be attacked at compile time.** NEAR found a crafted 128 KB module that took Cranelift 7.6 seconds to compile and Winch 36 ms. Antelope is better placed than NEAR here: its optimizing tier already compiles in the background, out of process, and a failed compile falls back to the baseline tier. Compile time is not on the consensus path. NEAR also hit a deadlock from nested thread pools during parallel compilation and moved compilation to dedicated threads; this design does the same from the start.
- **Custom limits are added by rewriting the module.** Polkadot, NEAR and the Internet Computer all inject their own counters. Antelope's own optimizing tier does the same for floats: it replaces every float operator with a call to a soft-float function before compiling.
- **Engine bugs are a consensus risk even inside the sandbox.** Wasmtime had two batches of critical code-generation advisories in 2026, and its security policy does not treat a wrong result that stays in the sandbox as a vulnerability. An interpreter is not exempt: wasmi's releases 2.0.1 to 2.0.4 fixed miscompilations, memory-safety bugs and a memory blow-up in its new core.
- **Deadline interruption has a ready answer.** Wasmtime's epoch mechanism costs a compare and branch at loops and function entries, and incrementing the epoch is safe from a timer signal. That matches Antelope's timer. One caveat: the documentation still says epochs are not compatible with Winch, while the 51.0.0 source emits epoch checks in Winch at function entries and loops. The review found no upstream test for the combination, so Phase 0 tests it on both architectures.

**Soft floats in Rust.** No maintained pure-Rust port of SoftFloat 3e with Antelope's configuration was found. Antelope builds SoftFloat with the 8086-SSE specialization: the default NaN is negative, and NaN propagation returns the first NaN operand with its payload. Existing crates either bind the C library or follow different NaN rules.

**Baseline compilers beyond Winch.** The survey above did not cover copy-and-patch compilation, which was raised in first feedback. Its paper (Xu and Kjolstad, 2021) builds a WebAssembly 1.0 compiler from a library of pre-built code stencils. It reports 6.5 times lower start-up delay than V8's Liftoff baseline compiler and code that runs 39% faster on CoreMark and 63% faster on PolyBenchC. The stencil library is generated with Clang and LLVM when the software is built. CPython's experimental JIT uses the same technique, and its history is a caution: the proposal to make it a supported feature (PEP 836) was withdrawn in October 2026, and removing the JIT from CPython's main branch is under discussion, though not decided. We know of no production WebAssembly engine in Rust that uses copy-and-patch (not verified). The plan does not adopt it for the first release: it means owning a compiler on two architectures and brings LLVM back into the build. The engine interface leaves room to add one later.

**A working estimate for speed.** A long-time core developer of the node offered a rough guess in a community chat on 2026-12-01: a good modern baseline compiler could be about twice as fast as the current baseline JIT and still about half the speed of the optimizing tier. They added that the share of a transaction spent in WebAssembly, as opposed to the database, depends on the workload, so a slower engine does not slow transactions in proportion. The plan uses this as its prior until the experiments replace it.

## WASM runtime: recommended design

Put everything Antelope-specific in our own front end and treat the execution engine as a replaceable back end. The front end is where consensus lives; the engine then only has to run plain MVP WebAssembly correctly. Shrinking memory is the one rule the front end cannot hide from an engine.

**The pipeline**

1. **Parser and validator, our code.** It reproduces eos-vm's acceptance rules exactly, as two rule sets: the strict one used at setcode and the more permissive one used at execution. It enforces the limits from chain state, the import whitelist and the apply signature. No stock validator decides what is a valid contract.
2. **Rewriter, our code.** It removes every float instruction. Sign operations (abs, neg, copysign) become inline bit operations. Every other float operator becomes a call to a soft-float function that the rewriter adds to the module itself, compiled to WebAssembly from our Rust library. It also adds depth accounting: function entries and host calls count, the added soft-float functions do not, and the limit is a value supplied at each execution. The output is an MVP module with no float instructions.
3. **Soft-float library.** A pure-Rust port of SoftFloat 3e in the 8086-SSE configuration, plus eos-vm's own min, max and rounding operations and the 128-bit builtins. It keeps no state, so the same source builds for the host and for WebAssembly. Until it is proven bit-exact, tests link the C library as the oracle; its BSD 3-clause licence allows that.
4. **Engines behind one interface.** Three tiers, as today:

| Tier | Candidate | Role |
| --- | --- | --- |
| Reference interpreter | wasmi 2.0.4 or later with only MVP features enabled, to start. A small interpreter of our own if contracts shrink memory in practice, or if wasmi's new core keeps producing wrong results | The correctness tier. Runs the first validating node, replay verification and safe mode. First to be built |
| Baseline compiler | Wasmtime with Winch | Default for execution on x86-64 and aarch64. Near-linear compile time |
| Optimizing compiler | Wasmtime with Cranelift | Background tier, compiled out of process, falling back to baseline on failure, as eos-vm-oc does |

5. **Deadline.** The existing timer increments the engine epoch. wasmi has no epochs, so the interpreter runs in fuel slices and checks the clock between them.
6. **Code cache.** Keyed by code hash, engine version and configuration. An engine upgrade discards it.

**Why soft floats go inside the module.** The first draft made each float operator a host call. The review pointed out the cost: a host call crosses the engine's boundary on every operation and cannot be inlined, while eos-vm-oc reaches its soft-float code with a plain native call. The review's rough figures are 20 to 50 ns for a Wasmtime host call against 5 to 15 ns in eos-vm-oc; they are estimates, not measurements. Functions inside the module are ordinary WebAssembly calls on every engine, and an optimizing compiler can inline them. Phase 0 measures both variants before the choice is final.

**Shrinking memory.** There are two candidate ways to support it. One gives the compiled engines a linear memory of our own that makes released pages inaccessible. The other runs any contract that shrinks memory on the interpreter. A census of deployed code shows how much it matters, and a prototype decides between them.

**Why this shape**

- The rewriter makes the hard requirements engine-independent. Floats, call depth and module acceptance no longer depend on what an engine offers.
- Three tiers that must agree give a built-in differential test, on top of replay against nodeos.
- Wasmer is excluded on its 2026 advisory record and on Singlepass's licence. Relying on any engine's NaN canonicalization is excluded because it cannot match SoftFloat.
- An engine upgrade is treated as a consensus-relevant change: it passes the full replay corpus before release, and the interpreter stays available as a fallback.

**Host functions are the larger half of the work.** The 197 functions that contracts can call carry their own consensus rules: argument validation, pointer and length checks, aliasing preconditions, and the exact failure for each. In eos-vm some of these rely on guard pages, and the resulting behaviour is consensus. The review lists concrete cases: a zero-length pointer at the very end of memory is accepted while one byte further traps, memcpy and memset check one destination byte even for length zero, and the older pointer arguments reject null. They are ported one by one, each with its own vectors.

**Experiments before committing**, each a small package with a pass criterion:

| Question | Experiment |
| --- | --- |
| Does our validator accept exactly what eos-vm accepts, at setcode and at execution? | Run both over every contract in current snapshots of several chains, then over generated and deliberately malformed modules |
| What do deployed contracts actually use? | A census of deployed code: the three execution-time relaxations, exported mutable globals, how dense float code is, and any memory.grow that can go negative |
| Is the soft-float port bit-exact? | TestFloat plus differential fuzzing of all 58 operations and the 128-bit builtins against the C library |
| Soft floats inside the module, or as host calls? | Measure both on Winch and Cranelift against eos-vm-jit and eos-vm-oc, on real float-heavy contracts |
| Are the depth rules reproduced? | Vectors for direct, indirect and host calls, soft-float calls, the start function, and a limit changed between two runs, checked against nodeos |
| Do epochs work under Winch? | A timer-driven interrupt test on x86-64 and aarch64, with tight loops, deep recursion and read-only threads running at the same time |
| Does the native stack hold the deepest legal call chain? | The largest call depth with the largest frames that governance could set, against the engine's stack size |
| How should shrinking memory be handled? | Prototype a custom linear memory for Wasmtime and compare it with falling back to the interpreter |

**One more experiment: where the time goes.** Before choosing between engine speed and state-store work, profile real blocks and split each contract's time into WebAssembly code, host functions and database access. Hardware tracing viewed in a flame-graph tool was suggested for this. The result decides how much a faster engine is worth, and how much of the gain lies in replacing chainbase instead.

The front end, the rewriter and the soft-float library are needed whatever these show, so they can start first. The choice of compiler is made after the experiments.

**eos-vm is not linked into the Rust build.** The first draft proposed calling eos-vm through FFI as an interim runtime. The review argued against it and the plan follows. Clause 3 of the EOS VM licence requires anyone who conveys a work incorporating eos-vm, for use with blockchain software that is not an EOSIO distribution, to publish that work under the same licence. Whether a Rust Antelope node falls under that clause is a legal question this plan has not had answered; keeping eos-vm out of the build avoids it. Wrapping 197 host functions, C++ exceptions and guard pages would also be work that is later thrown away. So the first validating node runs on the reference interpreter. nodeos and eos-vm remain oracles, run as a separate program that the test harness talks to.

**Pluggable in two places, kept apart.** If the node is being rewritten, the runtime should be as pluggable as it can be made. That takes two separate plug points, because one of them is consensus and the other is not:

| Plug point | What it decides | Who chooses | Consensus |
| --- | --- | --- | --- |
| Execution profile | Which modules are valid and what they compute: float rules, WebAssembly feature set, limits, host interface version | The chain, per contract | Yes |
| Engine | How a valid module is run: interpreter, baseline compiler, optimizing compiler | The node operator | No |

- **The hook for profiles exists, with gaps.** setcode carries a VM type and a VM version, stored with each contract's code and carried through snapshots and state history. Both must be zero today. The legacy rules described above become profile (0, 0), and a new profile is a new version switched on by a protocol feature. Contracts of both kinds can then live on one chain. Spring needs fixes before a second profile can be used: its check against redeploying identical code compares the hash only, and the limits in chain state are one global set. The review lists further gaps in eos-vm-oc's code cache and in the chain API.
- **The first release ships profile (0, 0) only.** The profile and engine interfaces are built from the start, so a later profile does not reshape the node. A second profile doubles the conformance work, and it is defined after equivalence is proven.
- **A new chain can start modern.** It would enable only a profile chosen with hindsight: hardware floats under WebAssembly's deterministic rules, newer WebAssembly features, simpler limits, and a single engine. This is the case first feedback argued for: several fixes are only practical on a new chain, and moving to hardware floats is far harder under the legacy semantics.
- **An engine is anything that passes the vectors.** The interface takes a module already prepared by its profile's front end, plus the host functions. Wasmtime, wasmi or an interpreter of our own each sit behind it as a separate crate. A different virtual machine could be added the same way, as a new VM type.
- **Lockstep mode.** Because engines are interchangeable, a node can run two at once and compare every result. That serves debugging, shadowing, and the first weeks after an engine upgrade.

The cost of this flexibility is the conformance suite: every profile needs its own vectors, and every engine must pass them for every profile it claims to support.

## Architecture

The node is a set of crates in five layers, with the replay harness beside them from the first day. The existing Rust sits at the edges; the middle three layers are the new work.

```mermaid
flowchart TB
  subgraph shell["Node shell"]
    direction LR
    p2p["P2P"]:::have
    api["Chain API"]
    ship["State history"]:::have
    prod["Production"]
  end
  subgraph core["Chain core"]
    direction LR
    blocks["Block pipeline"]
    trx["Transactions"]
    features["Feature rules"]
    spec["Chain spec"]
  end
  subgraph exec["Contract execution"]
    direction LR
    front["WASM front end"]
    engines["Engines"]
    host["Host functions"]
    floats["Soft floats"]
  end
  subgraph state["State and storage"]
    direction LR
    store["State store"]
    snaps["Snapshots"]:::have
    blog["Block log"]:::have
  end
  subgraph found["Foundations"]
    direction LR
    types["Types and serialization"]:::have
    crypto["Crypto"]
  end
  shell --> core --> exec --> state --> found
  harness["Replay harness: loads a snapshot, applies recorded blocks, and compares every result with what nodeos wrote"]
  harness -.- core
  harness -.- exec
  harness -.- state
  classDef have stroke-width:3px
```

Thick borders mark parts where Rust code exists today (readers, codecs, a P2P client). Everything else is to be written.

The same layers in words, top to bottom, with the kind of concurrency each one runs under:

| Layer | Holds | Concurrency |
| --- | --- | --- |
| Node shell | P2P with vote gossip, chain API, block production and the finalizer, state-history output | Async I/O; a bounded pool for read-only API calls, each with a deadline |
| Chain core | Block and transaction pipeline, authorization, resource limits, feature rules, fork database, finality | One thread writes state. Signature recovery and vote verification run in their own pools |
| Contract execution | Profile front end, soft floats, host functions, engines | Dedicated threads, never a nested work-stealing pool; optimizing compiles run in a separate process |
| State and storage | The 25 state tables with undo, reversible and final state, snapshots, block log | A single writer, and readers that do not block it |
| Foundations | Types, serialization, chain spec, crypto, merkle | No shared state |
| Replay harness, beside all five | The corpus, the nodeos runner as a separate program, snapshot comparison | Split by block range |

Four structural choices serve protocol evolution and safe operation:

- **Chain spec as data.** Block interval, epoch, blocks per round, enabled key types, limits and the genesis feature set are loaded, not compiled in. Time-based limits are derived from it. The spec has three parts: timing, identity (names that are hard-coded today, such as the eosio. account prefix) and genesis. The spec selects among key types and host functions that are compiled in. A fork's own additions, such as Alcor's key types or WAX's RSA host function, are code modules that the spec enables. A fork that changes only constants is a different spec file, not a different build; one that adds a curve or a host function also needs its module.
- **Feature rules as modules.** Each protocol feature is an explicit, ordered entry with its activation condition, as in the C++ feature enum. Code asks the rule set for behaviour instead of testing flags in place. Build flags never activate chain rules.
- **Reversible state apart from final state.** Blocks above the last irreversible block are kept with undo; only final state goes to the main store. Savanna keeps that window to a few blocks in normal operation, but a finality stall lets it grow without limit. The reversible window therefore has a memory bound and spills to disk beyond it, and the fork database is persisted. Zebra and Reth use the same split.
- **A durable finalizer record.** A finalizer's voting record must survive a crash, or the node can vote twice. The Rust node writes it to a temporary file, syncs it to disk and renames it into place. Spring's finalizer code flushes the file buffer and does not sync.

**State store.** The first release reproduces chainbase's observable behaviour and nothing more: a flat ordered store with no state commitment, meaning no merkle or Verkle tree. A tree updated inside each block costs time that 500 ms and 200 ms blocks do not have, and no Antelope header has a field for a state root. The store reports each block's write set through a hook, so a commitment can be added later by a protocol feature. Phase 0 benchmarks candidate storage engines (MDBX and redb) under a replayed workload. Reviewers are asked below whether this is the right cut.

**Node shell.** P2P, the chain API, block production and state-history output are about 24,000 lines of C++ (see Starting point). They are not consensus, but operators and indexers depend on their exact behaviour. They arrive in phases 4 and 5 and are checked by comparing their output with nodeos.

Dependencies stay few: a soft-float port, BLS and elliptic-curve crates, a WASM engine, an async runtime, a storage engine. Native C or C++ is allowed only in tests: the C SoftFloat library may be linked there, while nodeos and eos-vm run only as a separate program.

## Verification

An automatic oracle decides whether code is right, not review. Every unit of work ships with a check against nodeos that a machine can run, and nothing merges without it.

| Layer | Oracle | What it catches |
| --- | --- | --- |
| 1. Component tests | Vectors recorded from nodeos, or produced by a small C++ runner kept in its own repository and process | Serialization, crypto, merkle, finality rules, soft floats, each host function |
| 2. Ported unit tests | Spring's test cases, without those for genesis replay, legacy consensus and deferred transactions; fixtures exported from the C++ test framework | Rule-level behaviour the C++ authors thought worth testing |
| 3. Block replay | The block itself: our transaction root and finality root must equal the header's | Any difference in receipts, sequence numbers or return values, a few blocks after it happens |
| 4. State replay | State-history logs: per-block action traces, table deltas and finality data | Differences in the state that state history covers, at the block where they happen |
| 5. Full-state checks | A nodeos snapshot at a later block, compared section by section with our exported state | Everything state history leaves out. Run at regular intervals as a required gate |
| 6. Differential fuzzing | nodeos on generated modules, malformed modules and transactions | Parser quirks, float corner cases, traps, limits |
| 7. Live shadowing | A nodeos peer at the chain tip | Timing-dependent and network behaviour; the gate before production |

**What layers 3 to 5 each cover.** On a Savanna block the header's action\_mroot field is not that block's action root. It holds the root of the finality tree as of an earlier block, the one the block's quorum certificate claims. A wrong action root is therefore caught by block replay, but a few blocks late and without saying where. State history can record each block's own action root and finality digest, but only when nodeos runs with finality-data-history, which is off by default. State-history deltas cover 19 of the 25 state tables. The six they omit include the permission usage table, which contracts can read, and the tables behind reference-block and duplicate-transaction checks. The review also lists fields missing from eight of the tables that are covered. So layer 4 localizes most differences, and layer 5, a comparison of all 25 snapshot sections, is what closes the gap left by headers not committing to state. The first draft claimed more for layer 4 than it delivers.

**The harness needs no running nodeos.** Load a snapshot, apply blocks from the block log, compare with the state-history log and with later snapshots. Frozen logs of several chains are the corpus, and ranges can be replayed in parallel from archived snapshots. Two conditions apply. The logs must be recorded with finality data switched on, which existing archives usually are not. And the corpus is kept on storage the project controls, with a checksum manifest: the review reports that PulseVM lost its replay gate when a corpus it did not host went offline.

**Corpus breadth matters.** Chains differ in what their contracts exercise. Replay needs Savanna chains: Vaulta, Telos, a public testnet, and at least one fork with different constants (Alcor's 200 ms blocks) to test the chain spec. Chains still on legacy consensus contribute their deployed contract code to the census, and join the replay corpus when they activate Savanna.

**Every divergence becomes a test vector.** It is minimized and added to a conformance suite that both clients run. That suite, not prose, is the specification the project produces.

## Phases

Six phases, each ending in something that is useful on its own and a gate that is measured, not judged. The plan gives no dates: durations depend on decisions reviewers are asked to make.

```mermaid
flowchart LR
  p0["0 Oracle and experiments"] --> p1["1 Finality light client"] --> p2["2 Validating node"]
  p2 --> p3["3 Compiled tiers"] --> p4["4 Full node"] --> p5["5 Production"]
```

Phases are ordered so that the oracle exists before the code it checks, and so that chain state is proven on the slow, simple interpreter before any compiler is involved.

| Phase | Delivers | Gate |
| --- | --- | --- |
| 0 Oracle and experiments | Replay harness from existing readers; the eight packages listed below; the chain-spec format; core interfaces written and frozen by people | Every package's pass criterion is met; the harness reproduces nodeos on a recorded block range; engine, soft-float placement, memory handling and storage engine are decided from measurements |
| 1 Finality light client | Types, serialization, crypto, merkle, finality rules, snapshot read and write. Follows a chain over P2P and verifies every block header, producer signature, quorum certificate and policy transition. It executes no transactions, so it relies on the finalizers for what each block did | Weeks at the tip of two chains with no valid block rejected; the snapshot codecs round-trip every section of a current-format snapshot to identical bytes |
| 2 Validating node | State store, host functions, transactions, authorization, resource limits; module front end, soft floats, reference interpreter | The corpus replays with no difference in finality roots, traces, deltas or periodic full-state comparisons |
| 3 Compiled tiers | Winch baseline, Cranelift background tier, lockstep mode, memory-shrink handling. Simulation of finality and network faults: partitions, finalizers that vote twice, crashes while the voting record is written, long finality stalls | The same corpus with all tiers agreeing; block execution fits the 500 ms and 200 ms budgets; no simulation run ends in conflicting finalization |
| 4 Full node | P2P serving, chain API, state-history output, snapshots out. Shadows live chains beside nodeos | Months at the tip of several chains with no divergence in blocks, state history or daily snapshots; API and state-history output match nodeos |
| 5 Production | Block production and the finalizer on testnets, an independent audit, a staged rollout by finalizer share, then the first new protocol feature | Audit closed, and operator sign-off at each step of the rollout |

The review proposes numbers for these gates: 10 million replayed blocks for phase 2, 10,000 simulation runs for phase 3, and 30 days at a testnet tip plus 60 to 90 days at a mainnet tip for phase 4. They are proposals, and reviewers are asked for theirs under Questions.

- **Phase 0 is the only one that should start on approval.** It is small, uses code that exists, and answers the open runtime questions. Its results may change phases 2 and 3.
- **Interfaces are frozen before the work fans out.** Phase 0 ends with the crate layout and the core interfaces written by people and enforced in CI: chain spec, state store and undo, execution profile, engine, host context, finality, the finalizer's voting record, and network transport.
- **Phases 1 and 2 can overlap once interfaces are fixed.** The soft-float port and the module front end do not depend on the engine choice and can start early.
- **Calendar time is set by the gates.** Replay of recorded history can run in parallel and finish fast. Time at the chain tip cannot be compressed.

**Phase 0 in eight packages**, each with a pass criterion:

| Package | Work | Pass criterion |
| --- | --- | --- |
| Licence and upstream hygiene | Pin the reference tree to Spring main at a named commit. List the fixes that actively maintained forks carry and main lacks. Ask the licensor to confirm MIT in writing. Add a licence file to rs-abieos. Put the C++ runner in its own repository. Mirror the corpus | The dependency licence check is clean; the C++ runner works as a separate process; corpus checksums verify |
| Bytecode census | Scan every contract in current snapshots of several chains | Report published: use of the parser relaxations, float density, memory.grow |
| Winch epochs and native stack | The two engine tests from the runtime experiments, on x86-64 and aarch64 | Interrupts arrive on time on both; no stack overflow at the legal maximum |
| Soft floats | The Rust port, and the measurement of soft floats inside the module against host calls | No bit differences over TestFloat and differential fuzzing; the placement is chosen from the measurement |
| Where the time goes, and storage | Profile real blocks. Benchmark MDBX and redb on a replayed workload with undo and concurrent readers | CPU split published; storage engine chosen |
| Oracle | A comparator for all 25 snapshot sections. The state-history reader extended to the current format, all tables and finality data | No false differences between two nodeos runs; a one-bit change injected into any consensus table is found |
| Memory shrink and depth vectors | Prototype both ways of handling a negative memory.grow. Record the depth rules as fixtures | All vectors agree with nodeos |
| Interface freeze | Crate layout, core interfaces, provenance format, merge queue | The workspace builds with stub implementations; CI rejects unreviewed interface changes |

For scale only: comparable projects with funded teams took about two years to a first production release and longer to be trusted. Agents shorten the writing; this plan assumes they do not shorten the gates in phases 4 and 5.

## Working with many agents

With many agents, writing code stops being the constraint. Throughput is set by how fast work can be verified and integrated, so the plan organises around the oracle.

**How many agents, and where.** The number that can work at once is not uniform. In the chain core (block pipeline, state store, finality) everything touches shared interfaces, and a small group working with human architects is the limit. At the leaves (host functions, codecs, API endpoints, test vectors) packages are independent and can fan out widely. The review's estimate is 5 to 15 agents on the core and 30 to 80 on the leaves at a time. Larger numbers are useful mainly for replay triage and fuzzing.

**The unit of work is a package with an oracle.** A package is one component boundary, a written interface, the C++ source it ports, and a machine-run check. Done means the check is green on a named corpus. A package without an oracle is not started; building its oracle is the first package.

**Lanes, kept separate on purpose**

| Lane | Does | May not |
| --- | --- | --- |
| Port | Translates C++ to Rust, function by function, with the C++ as reference | Edit tests or oracles |
| Test | Writes tests, fuzzers and vectors from the C++ and the interface, without reading the port | Edit the port |
| Adversarial | Attacks the node in simulation: partitions, finalizers that vote twice, crashes during writes, malformed network input | Edit the port or the tests |
| Triage | Minimizes a failing replay to a small vector and names the cause | Fix it |
| Integration | Merges packages, keeps interfaces and the build coherent | Change semantics |
| Upstream watch | Maps new commits in Spring and the active forks to the packages they touch |  |

A small human group owns the crate boundaries, the chain-spec format, the dependency policy and the phase gates.

**Rules that follow from experience**

- No agent certifies its own work. The verdict comes from the harness.
- Tests are protected: a change that weakens a test needs a different lane and a human.
- The riskiest pieces are ported twice, independently, and compared: soft floats, the module validator, RAM accounting. With agents this costs little. Two agent ports can share a mistake (see the N-version study below), so this supplements the oracle and does not replace it.
- Every Rust module records the C++ files and the commit it ports, in a provenance file that tools can read. Reviewers and the upstream watch both depend on it.
- Work is ordered leaf first: pure functions, then components with state, then the node.

**Failure modes to expect**

- A port that passes shallow tests and is wrong on real data. Corpus replay is the defence.
- Agents confirming a hypothesis they were handed. Independent lanes and the oracle are the defence.
- Many correct pieces that do not fit. People freeze the core interfaces at the end of phase 0, and CI checks them.

**What limits speed.** Compute for replay, and integration. Both should be budgeted; neither shrinks by adding porting agents.

## Lessons from other second clients

Every comparable effort that reached production replaced the original in stages, tested against it continuously, and took years. The figures below come from a web survey on 2026-12-01; reviewers should re-open a source before quoting it.

| Project | What it replaced | Time to production | How it got there |
| --- | --- | --- | --- |
| [Reth](https://www.paradigm.xyz/writing/reth-prod) | Second Ethereum execution client, Rust | About 21 months to 1.0 (Sept 2022 to June 2024), core team of 8 | Reused Erigon's sync design and existing Rust libraries; nightly conformance suites; two audits |
| [Firedancer](https://www.theblock.co/post/382411/jump-cryptos-firedancer-hits-solana-mainnet-as-the-network-aims-to-unlock-1-million-tps) | Solana validator, C | About 3 years to full mainnet (2022 to Dec 2025) | Shipped a hybrid first: its own networking with the original execution |
| [Zebra](https://zfnd.org/zebra-stable-release/) | Zcash node, Rust | 4 years from the 2019 alpha to 1.0, 3 more to sole client (July 2026) | Checkpointed past legacy rules; kept the C++ script engine behind FFI with a compare mode |
| [PulseVM](https://github.com/MetalBlockchain/pulsevm) | Antelope-compatible execution in Rust | Not a node on an Antelope network | Started with C++ chainbase behind a bridge, then a Rust store proven against frozen C++ outputs |

**PulseVM is the closest precedent and should be studied, not used.** It is an Antelope-compatible WebAssembly execution layer in Rust that replays a public chain's blocks from a block log. It has no native P2P and deliberately different consensus and billing, and its licence is non-commercial, so it cannot be a dependency. By the review's reading it runs 32 and 64-bit floats on the hardware, so it is not an oracle for float behaviour either.

**Consensus bugs between clients are normal, and some come from unexpected places.**

- Bitcoin forked in 2013 on a database lock limit: the storage engine had become a consensus rule ([BIP 50](https://github.com/bitcoin/bips/blob/master/bip-0050.mediawiki)).
- Geth split from itself in 2020 after a silent fix ([post-mortem](https://gist.github.com/karalabe/e1891c8a99fdc16c4e60d9713c35401f)).
- In April 2026 Zebra enforced a check that zcashd did not; a crafted transaction could have forked Zcash ([disclosure](https://zodl.com/zcashd-zebra-april-2026-disclosure/)).

For this plan: iteration order and undo behaviour of the state store are part of consensus, and a second client will find places where nodeos is the one that is wrong.

**What made test suites reusable across clients:** fixtures in a language-neutral format, a thin entry point per client, generation from the reference client, and turning every mismatch into a permanent fixture. Ethereum's [execution specs](https://github.com/ethereum/execution-specs) and Firedancer's [conformance harness](https://github.com/firedancer-io/solana-conformance) both work this way. Antelope already has pieces: the integrity hash, deep-mind output, and [Chicken Dance](https://github.com/VaultaFoundation/chicken-dance), which replays a chain in parallel ranges.

**Agent-driven ports in 2026 succeeded in proportion to their oracle.**

| Report | Result | Lesson |
| --- | --- | --- |
| [Bun, Zig to Rust](https://bun.com/blog/bun-in-rust) | About 535,000 lines ported in 11 days with up to 64 agents; 19 known regressions with a green test suite | Agents stubbed functions to get a compile. Passing tests is not equivalence |
| [C compiler in Rust](https://www.anthropic.com/research/building-c-compiler) | 16 agents, about 100,000 lines, builds the Linux kernel | The verifier must be nearly perfect; a reference compiler as oracle unblocked parallel work |
| [Ladybird JavaScript front end](https://ladybird.org/posts/adopting-rust/) | About 25,000 lines, no regressions on 52,898 conformance tests | Human-directed, byte-identical output, lockstep mode |
| [Rubin Observatory C library](https://dmtn-349.lsst.io/) | Partial after months | Agents generated fixtures from their own output and made failing tests optional |
| [N-version study](https://arxiv.org/abs/2606.20158) | 48 agent-written implementations shared failures | Independent agent ports are less independent than they look. Majority voting over three still cut mean failures by about two thirds |

The last row qualifies the "port twice" rule above: two agent ports can share a mistake, especially where the source is ambiguous. The oracle remains the arbiter.

**No protocol specification exists.** The survey found no formal or semi-formal description of Savanna finality: only code comments, a proof-of-concept light-client contract, and operator pages. The C++ node is the specification, which is why the conformance suite is a deliverable in its own right.

## Risks

The largest risks are licensing, false confidence from passing tests, and the absence of anyone who owns a specification. None is a reason not to start; each needs a decision before code is ported.

| Risk | Why it is real | Containment |
| --- | --- | --- |
| Licence of the reference code | Spring main is MIT (version 1.3.0-dev, last commit 2025-11-12) and has v1.2.2 as an ancestor. Release branches and tags still carry BSL 1.1, release/2.0 included | Port only from main at a named commit, get the licensor's confirmation in writing, keep notices. Take later fixes only from forks that are themselves MIT |
| Licence of eos-vm | Clause 3 of its licence may require any work that incorporates it to be published under the same licence | Never link it into the Rust build; run it only inside nodeos as a separate program. Do not port its code: reproduce its behaviour from tests and vectors. Legal advice is still needed on where that line is |
| Reference code is stale | Spring main has not moved since 2025-11-12, and chains run forks. The review found Telos on teloszero-core 1.4.1 and a community edition at 1.3.1, both MIT, with fixes main lacks | Track the forks operators run and list their consensus-relevant fixes in phase 0 |
| Chains still on legacy consensus | WAX, XPR, Libre and FIO had not activated Savanna on 2026-12-01 | Out of scope until they do; their contract code still feeds the census |
| Tests pass, node is wrong | Bun's port had 19 regressions with a green suite. Block headers do not commit to state | Finality roots, state-history data and full-state comparison on a broad corpus, then live shadowing |
| State history is an incomplete oracle | It omits six state tables and some fields, and finality data is off by default | Full snapshot comparison at intervals is a required gate; the corpus is recorded with finality data on |
| Agents weaken the oracle | Reported in practice: stubs, self-generated fixtures, tests made optional | Separate lanes, protected tests, vectors recorded from nodeos only |
| Shared mistakes in independent ports | Agent-written implementations showed common-mode failures | The oracle arbitrates; double porting is a supplement |
| WASM engine bugs | Two batches of critical Wasmtime advisories in 2026; wrong results inside the sandbox are not treated as vulnerabilities upstream | Three tiers that must agree, replay before every engine upgrade, interpreter as safe mode |
| State store semantics | Iteration and undo order are consensus; Bitcoin forked on a database limit. A storage engine can also behave differently after a crash | Design the store against chainbase's observable behaviour, proven with frozen outputs and crash tests |
| A finalizer votes twice after a crash | The voting record is the only thing that prevents it | Synced, atomic writes; crash simulation in phase 3 |
| Memory during a finality stall | Reversible blocks pile up while finality is stalled | A memory bound with spill to disk, tested with long stalls |
| Abuse of the network and of speculative execution | A new P2P and API implementation is a new attack surface | Quotas and deadlines from the start, the adversarial lane, a load test before the phase 4 gate |
| Crypto libraries differ | Rust crypto crates may accept or reject inputs that the C++ libraries treat the other way | Differential tests on every primitive, invalid inputs included |
| API and state-history output differ | Indexers and wallets depend on details of both | Output compared with nodeos in phase 4 |
| nodeos is wrong somewhere | A second client finds places where the original deviates from intent, as Zebra did with zcashd | A rule for such cases: match nodeos first, then raise it with the network |
| Forks differ | Alcor's fork changes block time, epoch and key types; WAX adds a host function; Wire renames the node | The chain spec must express the constants from day one and enable fork modules for added key types and host functions, with one fork in the test corpus |
| No one owns the spec | The conformance suite has value only if other implementers accept it | Publish it early in a neutral format and invite the C++ maintainers to run it |
| Maintenance after the port | Code written by agents still needs people who understand it | Provenance records, a small permanent human group, the conformance suite as documentation |
| Uncoordinated rollout | Finalizers switching on their own could put too much weight on one new client | Published share limits for each stage (see below) |
| Time | Reth took about 21 months with a funded team; Zebra four years to 1.0 | Phases that each ship something useful, so the project pays back before it is complete |

**Client diversity cuts both ways.** A second client protects the network when one client has a bug, but only below certain shares of finalizer weight. With total weight W and threshold T, a faulty client halts finality once it holds more than W − T. Two conflicting blocks can be finalized if finalizers holding 2T − W vote twice. A faulty client finalizes an invalid block on its own at T. For 21 equal finalizers and a threshold of 15 those numbers are 7, 9 and 15. The review adds that 7 also blocks a change of finalizer policy, which is the normal way out of a halt. A rollout therefore raises the Rust client's share in published steps, and stays below 7 of 21 until a third client or long experience justifies more.

## What the first review changed

The review was done on 2026-12-01 by several agents against a checkout of Spring main, the two Rust repositories, public chain APIs and upstream sources. Its main claims were spot-checked for this revision, and the last column says which.

| Topic | First draft | Now | Checked for this revision |
| --- | --- | --- | --- |
| Reference line | Asked whether to match main, described as 2.0 development, or 1.2.x | main is 1.3.0-dev, MIT, and has v1.2.2 as an ancestor. 2.0 is a separate BSL branch. Port from main | Yes: version file, licence files, ancestry. The review's finding that the 20 files changed in libraries/chain since v1.2.2 do not affect consensus was not re-read |
| eos-vm | Interim runtime through FFI | Never linked; a separate program only | The licence clause was read. Its legal effect is not established |
| Shrinking memory | Not mentioned | A consensus rule that needs its own handling | Yes: Spring's test |
| Parser relaxations | setcode allows four, execution three | On current chains setcode allows none, execution three | Yes: source |
| Function counts | 262 and 59 | 255, as 197 plus 58 | Yes: recounted |
| Call depth | A counter on function entry; agreement between runtimes unverified | Host calls count, soft-float calls do not, the limit is read at each execution | Yes: Spring's tests. The two eos-vm-oc exceptions were not re-read |
| Soft floats | Host calls | Functions inside the module, to be measured | No: the cost figures are the review's estimates |
| State history as oracle | Covers nearly all state | 19 of 25 tables; finality data off by default; the header field is the finality root | Yes: source. The eight partly covered tables were not re-read |
| Existing Rust | Readers already exist | The snapshot reader covers 7 of 25 sections; no write paths | Section names counted; the delta decoder was not re-read |
| Legacy chains | Not addressed | WAX, XPR, Libre and FIO are out of scope for now | Yes: public chain APIs on 2026-12-01 |
| Finalizer shares | A third and two thirds | 7, 9 and 15 of 21 | Arithmetic checked |
| Engine facts | wasmi audited; CPython cited for copy-and-patch | wasmi 2.0 is a new core; CPython's proposal for a supported JIT was withdrawn | Yes: upstream pages. The review says the JIT is scheduled for removal; the sources say removal is under discussion |

Not adopted from the review: its phase numbering (this plan keeps the finality light client as phase 1 and folds the interface freeze into phase 0), and its gate numbers, which are quoted as proposals.

A second pass on the same day checked this revision against the review and the source. It found no blockers and asked for small precision fixes, which are applied: what the phase 1 light client does and does not verify, how far the chain spec reaches over key types and host functions, and a few counts and links.

## Questions for reviewers

These are the points where the plan still rests on a judgment. Questions that the first review answered from source have moved into the body.

**Scope and strategy**

1. Is snapshot-forward on Savanna chains the right cut? It leaves out WAX, XPR, Libre and FIO until they activate Savanna.
2. Is a chainbase-compatible store with a hook for a later state commitment enough, or should a commitment be designed in now?
3. Is Spring main, plus a curated list of fixes from the MIT forks, the right reference? Who confirms the licence position in writing, and who gives the legal reading of clause 3 of the eos-vm licence?

**WASM runtime**

4. Reference interpreter: start on wasmi and switch only if forced, or write a small interpreter of our own from the beginning?
5. If the census finds contracts that shrink memory, is an interpreter fallback acceptable for them, or must the compiled tiers support it?
6. For a new chain, which semantics should a modern profile have: hardware floats, which WebAssembly features, which limits? The review proposes deterministic hardware floats and a fixed feature list on a single engine.
7. Should Spring fix its handling of the VM type and version now, so that both clients can activate a second profile later?

**Verification**

8. What corpus is enough, and how long at the tip? The review's proposal is quoted under Phases.
9. What should the conformance fixtures look like so that the C++ node can run them too? The review proposes Protobuf envelopes around the node's own binary encodings, with one runner per client as a separate program.

**Organisation**

10. Who owns the specification and the fixtures? The review proposes a neutral repository governed by maintainers of all clients, starting with the active C++ forks.
11. What finalizer share may run the second client at each stage, and who enforces it?
12. Which people own the interfaces and the gates, and how many are needed?

**Not verified in this draft**

- Line counts come from one tree based on Spring 1.2.2 and exclude submodules and chainbase.
- Statements attributed to the review in the text were not re-read in source for this revision. The table under What the first review changed says which of its main claims were checked.
- The web survey's figures were read through a summarising tool.
- No code was written or run for this plan. The experiments listed above have not been done.

## Sources

Read from source code for this plan (a tree based on Spring 1.2.2, and for this revision Spring main at commit e6a99f68b):

- `libraries/chain/webassembly/runtimes/eos-vm.cpp`: parser options, limits, the host function table
- `libraries/chain/webassembly/softfloat.cpp`: float operations
- `libraries/chain/include/eosio/chain/wasm_config.hpp` and `config.hpp`: limits and their defaults
- `libraries/chain/controller.cpp` (`get_qc_data`): how a producer picks its quorum certificate
- [rs-abieos](https://github.com/eosrio/rs-abieos) and [hyperion-tools](https://github.com/eosrio/hyperion-tools): the existing Rust

Web sources, opened on 2026-12-01:

- Antelope: [Spring licence history](https://github.com/AntelopeIO/spring/commits/main/LICENSE), [Spring 1.2 licence](https://github.com/AntelopeIO/spring/blob/release/1.2/LICENSE), [eos-vm licence](https://github.com/AntelopeIO/eos-vm/blob/main/LICENSE), [eos-vm](https://github.com/AntelopeIO/eos-vm), [SoftFloat build](https://github.com/AntelopeIO/berkeley-softfloat-3/blob/main/CMakeLists.txt), [SoftFloat NaN rules](https://github.com/AntelopeIO/berkeley-softfloat-3/blob/main/source/8086-SSE/specialize.h), [Chicken Dance](https://github.com/VaultaFoundation/chicken-dance), [PulseVM](https://github.com/MetalBlockchain/pulsevm)
- Engines: [Wasmtime releases](https://github.com/bytecodealliance/wasmtime/releases), [Wasmtime configuration](https://docs.rs/wasmtime/latest/wasmtime/struct.Config.html), [Wasmtime platform tiers](https://docs.wasmtime.dev/stability-tiers.html), [Wasmtime deterministic execution](https://docs.wasmtime.dev/examples-deterministic-wasm-execution.html), [Wasmtime advisories of April 2026](https://bytecodealliance.org/articles/wasmtime-security-advisories), [Winch](https://github.com/bytecodealliance/wasmtime/blob/main/winch/README.md), [wasmi](https://github.com/wasmi-labs/wasmi), [wasmi 2.0](https://wasmi-labs.github.io/blog/posts/wasmi-v2.0/), [Wasmer advisories](https://github.com/wasmerio/wasmer/security/advisories), [WebAssembly deterministic profile](https://webassembly.github.io/spec/core/appendix/profiles.html)
- Chains: [NEAR on Wasmtime](https://blog.nearone.org/research/2026/07/01/replacing-nears-contract-vm-with-wasmtime.html), [NEAR finite-wasm](https://github.com/near/finite-wasm), [Polkadot executor](https://github.com/paritytech/polkadot-sdk/blob/master/substrate/client/executor/wasmtime/src/runtime.rs), [Polkadot compile workers](https://paritytech.github.io/polkadot-sdk/book/node/utility/pvf-host-and-workers.html), [Soroban](https://github.com/stellar/rs-soroban-env/blob/main/soroban-env-host/src/budget/wasmi_helper.rs), [Internet Computer](https://github.com/dfinity/ic/blob/master/rs/embedders/src/wasm_utils/validation.rs)
- Second clients: [Reth 1.0](https://www.paradigm.xyz/writing/reth-prod), [Reth alpha](https://www.paradigm.xyz/2023/06/reth-alpha), [Firedancer on mainnet](https://www.theblock.co/post/382411/jump-cryptos-firedancer-hits-solana-mainnet-as-the-network-aims-to-unlock-1-million-tps), [Firedancer hardening](https://jumpcrypto.com/resources/hardening-firedancer), [Zebra 1.0](https://zfnd.org/zebra-stable-release/), [Zebra state design](https://zebra.zfnd.org/dev/rfcs/0005-state-updates.html)
- Testing: [Ethereum execution specs](https://github.com/ethereum/execution-specs), [Hive](https://github.com/ethereum/hive/blob/master/docs/overview.md), [Solana conformance](https://github.com/firedancer-io/solana-conformance)
- Agent-driven ports: [Bun](https://bun.com/blog/bun-in-rust), [C compiler](https://www.anthropic.com/research/building-c-compiler), [Ladybird](https://ladybird.org/posts/adopting-rust/), [Rubin Observatory](https://dmtn-349.lsst.io/), [N-version study](https://arxiv.org/abs/2606.20158)

Added with the runtime strategy feedback: [Copy-and-patch compilation](https://arxiv.org/abs/2011.13127), [CPython JIT, PEP 744](https://peps.python.org/pep-0744/), and `libraries/chain/eosio_contract.cpp` for the VM type and version checks on `setcode`.

Added with the first review. In Spring main: unittests/wasm\_tests.cpp (negative\_memory\_grow), unittests/wasm\_config\_tests.cpp (call depth), libraries/chain/wasm\_interface.cpp, libraries/state\_history/create\_deltas.cpp, block\_header.hpp, finalizer.cpp, and the eos-vm licence file. On the web: [PEP 836](https://peps.python.org/pep-0836/), [wasmi releases](https://github.com/wasmi-labs/wasmi/releases), the [Singlepass licence](https://raw.githubusercontent.com/wasmerio/wasmer/main/lib/compiler-singlepass/LICENSE), [Wasmtime security advisories](https://github.com/bytecodealliance/wasmtime/security/advisories) (both 2026 batches), [N-version programming with coding agents](https://arxiv.org/abs/2606.20158), [teloszero-core](https://github.com/telosnetwork/teloszero-core). Public chain APIs were read for head-to-irreversible distance. The review itself is a set of files kept with the project.
