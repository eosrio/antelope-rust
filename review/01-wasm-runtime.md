# Technical Peer Review: WASM Runtime, SoftFloat, and Execution Profiles

**Target Document:** `Antelope in Rust: plan for a second node implementation` (draft dated 2026-12-01)  
**Reviewer Domain:** WASM Runtime, SoftFloat 3e, Execution Profiles, and Consensus Execution Edge Cases  
**Local Primary Source Audited:**
- `spring` — branch `main`, HEAD `e6a99f68b67abc4d89fe716755b2e1394a4991f7` (`v1.2.2-899-ge6a99f68b`); also cross-checked against tag `v1.2.2` where counts matter.
- `spring/libraries\eos-vm` — submodule commit pinned by Spring `HEAD`: `e5b1fc79c4b8d78f32749afa94a8d4c4d071f67f` (note: local submodule HEAD is `377c046ec834750614aec33e31ec739c2443f54d`, 10 commits ahead; all citations below reference pinned commit `e5b1fc79`).
- `spring/libraries\softfloat` — submodule `19cbea6c254cdbb5d539584e5696675de997721d` (uninitialized locally; verified live against `AntelopeIO/berkeley-softfloat-3` `main` on GitHub).

**Evidence Classification Legend:**
- **[Verified]** — Directly confirmed in `spring` source (`file:line`), pinned `eos-vm` commit `e5b1fc79`, or live upstream source/advisories fetched on 2026-12-01.
- **[Refuted / Inaccurate]** — Contradicted by primary C++ source or live upstream source; exact correction supplied.
- **[Unverified / Needs Experiment]** — Cannot be decided purely from static inspection; requires an empirical benchmark, chain census, or runtime test in Phase 0.

---

## Executive Verdict & Top Showstoppers

The draft's high-level separation — putting consensus validation, rewriting, and SoftFloat semantics into a Rust-owned front end while keeping execution engines pluggable behind it — is **architecturally sound**, and its exclusion of Wasmer Singlepass is **even stronger than stated**. However, primary-source verification against `spring` and live upstream Wasmtime/wasmi/CPython sources surfaced **seven high-impact corrections and overlooked consensus hazards** that must be fixed before Phase 0 starts:

1. **[Refuted / Showstopper] Negative `memory.grow` shrinks linear memory in Antelope (omitted from draft).** Both `eos-vm` and `eos-vm-oc` treat `memory.grow`'s operand as signed `i32`: negative arguments shrink linear memory, return the old page count, zero re-grown pages, and trap subsequent loads/stores to shrunk pages (`unittests/wasm_tests.cpp:2250`, `eos-vm:execution_context.hpp:118-131`, `gs_seg_helpers.c:18-57`). **No stock WebAssembly engine (Wasmtime, Winch, Cranelift, wasmi) supports shrinking linear memory.** The draft's "rewriter produces plain MVP WASM for stock engines" invariant breaks here unless `memory.grow` + bounds or a custom `MemoryCreator` / fallback handles negative deltas.
2. **[Refuted] `setcode` vs. execution parser relaxations are backwards for snapshot-forward.** Post-`CONFIGURABLE_WASM_LIMITS2` (mandatory on all Savanna/modern chains), `setcode` uses `wasm_config` where **0 of 4** parser relaxations are enabled (`wasm_interface.cpp:55-58`, `eos-vm.cpp:86-110`), while execution (`apply_options`, `eos-vm.cpp:113-121`) keeps **3 of 4** relaxations enabled (`allow_u32_limits_flags`, `allow_invalid_empty_local_set`, `allow_zero_blocktype`) to keep pre-upgrade contracts running. `allow_code_after_function_end` is `false` in both post-upgrade paths.
3. **[Refuted] Host function and SoftFloat counts are off by 7 and 1.** Spring registers **255** total host functions in `eos-vm.cpp` (**197** contract-callable `env.*` + **58** injected `eosio_injection.*` SoftFloat ops) — identical on `v1.2.2` and `main`. The draft's `262` and `59` are exact grep artifacts from counting line 304 (`register_eosvm_oc`) and the 6 `#define REGISTER_*` macro definitions (`eos-vm.cpp:310-343`).
4. **[Refuted / Q5 Architecture] Rewriting float ops into Wasmtime *host calls* is NOT performance-equivalent to `eos-vm-oc`.** `eos-vm-oc` calls C++ SoftFloat via a direct native `call *%gs:offset` (~5–15 ns), whereas Wasmtime host calls cross the full WASM-to-host trampoline (~20–50 ns/op) and block inlining. Injecting **pure-WASM integer SoftFloat functions** (compiled from the same `no_std` Rust SoftFloat crate) plus inline bitwise `abs`/`neg`/`copysign` eliminates host trampolines entirely and lets Cranelift inline hot float ops.
5. **[Refuted / Q7 Rewriter Flaw] Injecting a frame counter only on WASM function entry breaks consensus.** All three existing engines count `env.*` host calls against `max_call_depth` (verified in `wasm_config_tests.cpp:1056-1065`), while **excluding** injected SoftFloat ops (`wasm_config_tests.cpp:1067-1076`). A prologue-only counter misses `env.*` host calls at depth `D`.
6. **[Verified — Resolves Draft's Open Uncertainty] Wasmtime v51.0.0 Winch *does* implement `epoch_interruption` in code; the rustdoc comment is stale.** `crates/winch/src/builder.rs::set_tunables` allows `epoch_interruption`, and `winch/codegen/src/codegen/mod.rs::maybe_emit_epoch_check` + `winch/codegen/src/visitor.rs::visit_loop` emit checks at both prologues and loop headers. However, `tests/all/epoch_interruption.rs` has zero Winch test cases, so Phase 0 testing on x86-64 and aarch64 remains mandatory.
7. **[Refuted / Q16 Bombshell] CPython's copy-and-patch JIT (PEP 744) was withdrawn and slated for removal.** On 2026-10-19, CPython's JIT authors withdrew PEP 836 after the Steering Council froze JIT work in June 2026 over maintenance, safety, and debugging burden; CPython's copy-and-patch JIT is scheduled for removal in Python 3.16. Owning a custom copy-and-patch compiler is firmly **rejected**.

---

## 1. Verification of Antelope's WASM Rules in `spring`

### 1.1 Exact Counts & Audit Table

| Draft Claim | Draft Value | Verified Reality in `spring` | Status & Exact Citation |
| :--- | :--- | :--- | :--- |
| SoftFloat injected ops | 59 | **58** (`eosio_injection._eosio_*`: 20 f32 + 20 f64 + 18 conversions). The extra 1 is `#define REGISTER_INJECTED_HOST_FUNCTION` at line 310. | **[Refuted]** `eos-vm.cpp:310, 372-429` (same on `v1.2.2` and `main`) |
| Registered host functions | 262 | **255** total in `eos-vm.cpp`: **197** `env.*` + **58** `eosio_injection.*`. The extra 7 in `grep REGISTER_` are line 304 (`register_eosvm_oc`) + 6 `#define REGISTER_*` lines (`310, 316, 323, 329, 336, 343`). `eos-vm-oc` `intrinsic_mapping.hpp` has **264** table slots (197 `env.*` + 58 `eosio_injection.*` + 7 `eosvmoc_internal.*` + 2 deprecated slots). | **[Refuted]** `eos-vm.cpp:304-653`, `intrinsic_mapping.hpp:17-284` |
| 128-bit & compiler builtins | "128-bit integers and 128-bit floats" | **43** `env.__*` functions: **9** 128-bit integer ops (`__ashlti3`..`__umodti3`), **34** float/f128/i128-float ops (`__addtf3`..`__unordtf2`, including `__floatsidf`, `__fix*sfti`/`__fix*dfti`, `__float*tidf`). 8 of these delegate to `libraries/builtins/*.c` (`___fixtfti`, `___floattidf`, etc.). | **[Verified — Refined]** `eos-vm.cpp:586-628`, `compiler_builtins.cpp:10-266`, `libraries/builtins/` |
| Parser relaxations & `setcode` vs. execution | 4 options on; `setcode` & execution differ in 1 flag (`allow_code_after_function_end` at `setcode` only) | **Pre-`CONFIGURABLE_WASM_LIMITS2` only:** `setcode_options` has 4 relaxations `true`, `apply_options` has 3 `true` (`allow_code_after_function_end=false`). **Post-`CONFIGURABLE_WASM_LIMITS2` (all modern chains / Savanna):** `setcode` uses `wasm_config` with **0 of 4 relaxations** (`all false`), while `apply_options` still has **3 of 4 `true`**! Plus a **5th MVP deviation**: `forbid_export_mutable_globals = false` in all paths. | **[Refuted for snapshot-forward]** `wasm_interface.cpp:55-73`, `eos-vm.cpp:58-121`, `eos-vm:parser.hpp:187-191`, `wasm_tests.cpp:1849-1892` |
| `wasm_config` default limits (11 fields) | 528 pages, 251 frames, 20 MiB module & code, 8,192 locals, 1,024 globals, 1,024 table, 8,192 section, 64 KiB init mem, 1,024 nested, 8,192 symbol | Numeric defaults are **all exact**, **EXCEPT two critical semantic inaccuracies**: (1) `max_code_bytes` (20 MiB) caps **each individual function body** (`eos-vm:parser.hpp:575`), not total code size; (2) `max_func_local_bytes` (8,192) counts **non-parameter locals + peak reachable operand stack bytes** (`locals \| stack`), **NOT** function parameters (contradicting `interface.hpp:107`'s docstring!). Also verified 8 minimum governance bounds in `wasm_config.cpp:6-15`. | **[Verified values / Refined semantics]** `config.hpp:95-105`, `genesis_state.hpp:41-53`, `wasm_config.cpp:6-15`, `eos-vm:options.hpp`, `eos-vm:parser.hpp:122, 575` |
| Entry point & imports | Exports `apply(i64, i64, i64)`; imports from `env` on whitelist | Exact: only `external_kind::Function` imports allowed (`eos-vm:parser.hpp:425`), module must be `"env"`, name must be in `protocol_state_object.whitelisted_intrinsics`, signature must match `eos_vm_host_functions_t::resolve`. Post-`configurable_wasm_limits`, `apply` signature `(i64,i64,i64)->()` is checked directly in `eos-vm.cpp:103-106`. *(Note: downstream forks such as WAX add chain-specific intrinsics like `verify_rsa_sha256_sig`, which should be modeled as chain-spec / feature extensions.)* | **[Verified]** `eos-vm.cpp:70-106`, `eos-vm:parser.hpp:425` |
| SoftFloat 3e `8086-SSE` NaN rules | Default NaN negative; propagation returns first NaN with payload; `min`/`max` return NaN unchanged | Confirmed `8086-SSE` (`defaultNaNF32UI = 0xFFC00000`, `defaultNaNF64UI = 0xFFF8000000000000`, `defaultNaNF128UI64 = 0xFFFF800000000000`, `init_detectTininess = afterRounding`). **Critical nuance missed by draft:** SoftFloat `propagateNaN` **quiets** signaling NaNs (`\| 0x00400000` / `\| 0x0008000000000000`), **whereas** Antelope's custom `softfloat.cpp` `min`, `max`, `ceil`, `floor`, `trunc`, and `nearest` return signaling NaNs **unmodified (still signaling!)** — diverging from IEEE-754 and Wasm 1.0. | **[Verified — Critical nuance added]** `softfloat.cpp:34-61, 88-159, 202-223, 251-328`, `AntelopeIO/berkeley-softfloat-3` `source/8086-SSE/{specialize.h,s_propagateNaNF32UI.c}`, `CMakeLists.txt` |

### 1.2 Intrinsic Whitelist Evolution per Protocol Feature [Verified]

Verified across `libraries/chain/genesis_intrinsics.cpp` (168 entries) and `libraries/chain/controller.cpp:6304-6435` (29 additions across 11 protocol features): `168 + 29 = 197` — an exact 1:1 match with the 197 `env.*` registrations in `eos-vm.cpp`.

| Protocol Feature (`builtin_protocol_feature_t`) | Intrinsics Added to `protocol_state_object.whitelisted_intrinsics` | Count | Citation |
| :--- | :--- | :---: | :--- |
| *(Genesis)* | 43 compiler builtins (`__ashrti3`..`__trunctfsf2`), 9 privileged, 1 producer, 60 database, 10 crypto, 4 permission, 2 system, 5 cf-system, 3 action, 5 auth, 11 console, 6 cf-trx, 4 trx, 1 cf-data, 4 memory | 168 | `genesis_intrinsics.cpp:5-174`, `controller.cpp:2639-2641` |
| `PREACTIVATE_FEATURE` | `preactivate_feature`, `is_feature_activated` | +2 | `controller.cpp:6305-6310` |
| `GET_SENDER` | `get_sender` | +1 | `controller.cpp:6313-6317` |
| `WTMSIG_BLOCK_SIGNATURES` | `set_proposed_producers_ex` | +1 | `controller.cpp:6349-6353` |
| `ACTION_RETURN_VALUE` | `set_action_return_value` | +1 | `controller.cpp:6356-6360` |
| `CONFIGURABLE_WASM_LIMITS2` | `set_wasm_parameters_packed`, `get_wasm_parameters_packed` | +2 | `controller.cpp:6363-6368` |
| `BLOCKCHAIN_PARAMETERS` | `get_parameters_packed`, `set_parameters_packed` | +2 | `controller.cpp:6371-6376` |
| `GET_CODE_HASH` | `get_code_hash` | +1 | `controller.cpp:6379-6383` |
| `GET_BLOCK_NUM` | `get_block_num` | +1 | `controller.cpp:6386-6390` |
| `CRYPTO_PRIMITIVES` | `alt_bn128_add`, `alt_bn128_mul`, `alt_bn128_pair`, `mod_exp`, `blake2_f`, `sha3`, `k1_recover` | +7 | `controller.cpp:6393-6403` |
| `BLS_PRIMITIVES2` | `bls_g1_add`, `bls_g2_add`, `bls_g1_weighted_sum`, `bls_g2_weighted_sum`, `bls_pairing`, `bls_g1_map`, `bls_g2_map`, `bls_fp_mod`, `bls_fp_mul`, `bls_fp_exp` | +10 | `controller.cpp:6406-6419` |
| `SAVANNA` | `set_finalizers` | +1 | `controller.cpp:6431-6435` |
| **Total `env.*`** | *(matches all non-injected `REGISTER_*` in `eos-vm.cpp`)* | **197** | `eos-vm.cpp:351-652` |

### 1.3 Guard-Page & Host-Call Pointer Validation Semantics [Verified]

The draft notes that *"in eos-vm some of these rely on guard pages"* (line 177). Primary-source inspection shows the exact guard-page tricks that **become consensus rules** and must be reproduced explicitly in Rust bounds checks (without requiring OS guard pages on host calls):

1. **The `-1` pre-memory `PROT_READ` page quirk (`eos-vm:allocator.hpp:486` & `execution_interface.hpp:31-35`):**
   `eos-vm`'s `wasm_allocator` maps `max_memory (8 GiB) + 2*syspagesize` as `PROT_NONE`, then marks the **single page immediately before linear memory offset 0 as `PROT_READ`**! `validate_pointer<T>(ptr, len)` asserts `len <= u32::MAX / sizeof(T)` and then dereferences `*(memory + ptr + len * sizeof(T) - 1)`. Consequently:
   - `validate_pointer(ptr=0, len=0)` reads `memory[-1]` (inside the `PROT_READ` page) and **succeeds**, even on a 0-page `(memory 0)` contract! (Mirrored in `eos-vm-oc.hpp:58-89` where `jle` passes when `end == 0 && first_invalid_memory_address == 0`.)
   - `validate_pointer(ptr=mem_size, len=0)` reads `memory[mem_size - 1]` and **succeeds**; `validate_pointer(ptr=mem_size + 1, len=0)` reads `memory[mem_size]` (`PROT_NONE`) and **traps** even though `len == 0`!
   - On a contract with **no memory section at all**, `eos-vm-oc` sets `starting_memory_pages = -1` -> `first_invalid_memory_address = -65536`, and bumps `first_invalid_memory_address + 64 KiB` on trap (`eos-vm-oc.hpp:58-77`), so even `ptr=0, len=0` traps when no memory exists!
2. **`memcpy` / `memset` extra 1-byte destination check (`common.hpp:68-85`, `eos-vm-oc.hpp:219-236`):**
   Both `memcpy_params` and `memset_params` call `validate_pointer<char>(dst, 1)` *in addition* to `validate_pointer<char>(dst, size)`. Thus `memcpy(mem_size, 0, 0)` **traps** (`wasm_config_tests.cpp:888-889`), whereas `memcmp(mem_size, mem_size, 0)` succeeds!
3. **`legacy_ptr` non-null check (`common.hpp:99-101`, `eos-vm-oc.hpp:265-267`):**
   Every `legacy_ptr<T>` (e.g., `sha256` output, `__divti3` `ret`, `printi128`) asserts `ptr != 0` (`wasm_execution_error: "references cannot be created for null pointers"`), whereas `legacy_span<T>` and modern `span<T>` allow `ptr == 0`.
4. **Null-terminated strings (`execution_interface.hpp:44-47`, `eos-vm-oc.hpp:95-123`):**
   `eos-vm` calls `std::strlen(memory + ptr)` and relies on the trailing `PROT_NONE` guard page to SIGSEGV if no `\0` occurs before `mem_size`. In Rust, scan `mem[ptr..]` for `0u8`; if `ptr >= mem_len` or no `\0` is found, raise `wasm_execution_error`.
5. **Preconditions (`preconditions.hpp:69-168`):**
   - `core_precondition` (applied to modern `REGISTER_HOST_FUNCTION` / `REGISTER_CF_HOST_FUNCTION` — 86 functions): enforces **non-aliasing** across every pair of `span`/`argument_proxy` arguments (zero-length intervals never alias, lines 70-93).
   - `is_nan_check` (applied to `db_idx_double_*` and `db_idx_long_double_*` store/update/find_secondary/lowerbound/upperbound — 10 functions): rejects NaN secondary keys with `transaction_exception`.
   - `context_aware_check`, `context_free_check`, `privileged_check`: enforce execution-context and privilege gates before executing the host body.
6. **128-bit compiler builtin edge cases (`compiler_builtins.cpp:16-125`):**
   - `__divti3`: `i128::MIN / -1` returns `i128::MIN` unchanged (does **not** trap!), divide by 0 throws `arithmetic_exception`.
   - `__modti3`: `i128::MIN % -1` returns `0` (does **not** trap!).
   - `__ashlti3`/`__ashrti3`/`__lshlti3`/`__lshrti3`: **C++ UB hazard in `compiler_builtins.cpp:10-34`!** `__ashrti3` performs `*ret >>= shift` on host C++ `__int128` without masking `shift >= 128`! On x86-64/aarch64 C++ builds this inherits LLVM/Clang's shift lowering; differential testing against `nodeos` on `shift >= 128` is essential!

---

## 2. Deep-Dive Answers to Primary-Source C++ Questions (Q7 & Q17)

### Q7: Is call-depth frame counting identical across `eos-vm` interpreter, `eos-vm` JIT, and `eos-vm-oc`?

**Verdict: [Verified] Identical for pure WASM recursion, indirect calls, `start`, and normal `env.*` host calls — with TWO real consensus bugs/divergences in `eos-vm-oc` and ONE critical design flaw in the draft's rewriter.**

Let `D = max_call_depth` (`config.max_call_depth`, default **251**; pre-`configurable_wasm_limits` = `wasm_constraints::maximum_call_depth + 1 = 251`, `eos-vm.cpp:115, 149`, `executor.cpp:173-179`).

| Execution Case | `eos-vm` Interpreter (`execution_context.hpp`, `wasm_stack.hpp`) | `eos-vm` JIT x86-64 (`execution_context.hpp`, `x86_64.hpp`) | `eos-vm-oc` LLVM (`executor.cpp`, `LLVMEmitIR.cpp`, `eos-vm-oc.hpp`) | Identical? |
| :--- | :--- | :--- | :--- | :--- |
| **Initial counter at `apply()` entry** | `call_stack _as` capacity = `D`. `execute()` pushes 1 frame (`push_call<true>`) -> `_as.size() == 1`. | `execute<N>()` loads `%ebx = D` (`execution_context.hpp:496, 537`). Entering `apply` does **not** decrement `%ebx`; inside `apply`, `%ebx == D`. | `cb->current_call_depth_remaining = D + 1` (`executor.cpp:218`). `apply` prologue decrements `D+1 -> D` (`LLVMEmitIR.cpp:1243-1250`). | **Yes** (`apply` = frame 1; `D - 1` nested frames remain) |
| **Direct `call` to WASM func** | `call()` (`execution_context.hpp:595-610`) calls `push_call(index)` (`_as.push`, fails via `managed_vector::at` when `index == D`). Allows `D` total live frames (`apply` + `D-1` nested). | `emit_call()` (`x86_64.hpp:314-326, 2187-2197`) emits `decl %ebx; jz stack_overflow` **at call site** before `callq`, `incl %ebx` on return. Allows `D-1` nested calls (`%ebx: D -> 1`), traps on call #`D` (`1 -> 0`). | Callee prologue decrements `depth`; traps if `depth == 0` (`LLVMEmitIR.cpp:1245-1248`). Epilogue increments `depth` (`1269-1273`). Allows `D` live frames (`depth: D -> 1`), traps on frame #`D+1` (`1 -> 0`). | **Yes** (`wasm_config_tests.cpp:1037-1054`) |
| **`call_indirect` to WASM or host func** | `interpret_visitor.hpp`: checks table bounds & signature first, then calls `context.call(fn)` (pushes frame). | `emit_call_indirect()` (`x86_64.hpp:328-358`): runs `emit_check_call_depth()` **before** table bounds & type check! (Different trap message if both OOB & at depth `D`, same `wasm_execution_error` consensus reject.) | `LLVMEmitIR.cpp:752-837`: checks table bounds & type first; depth checked in callee prologue (WASM) or host wrapper (`env.*`). | **Yes for accept/reject** (minor trap-order difference on OOB at depth `D`) |
| **Normal `env.*` host call** | `call(index < imports)` explicitly calls `push_call(activation_frame{nullptr, 0})` before `_rhf`, then `pop_call()` (`execution_context.hpp:595-604`). **Counts as 1 frame!** | `emit_call` / `emit_call_indirect` decrements `%ebx` at call site for **all** targets including host stubs (`x86_64.hpp:316, 330`). **Counts as 1 frame!** | `eos-vm-oc.hpp:341-353`: `if constexpr(!is_injected)` emits `cmpl $1, %gs:current_call_depth_remaining; jne 1f; callq depth_assert`. **Counts as 1 frame!** | **Yes** (`wasm_config_tests.cpp:1056-1065`) |
| **Injected SoftFloat op** | Native opcode in `interpret_visitor.hpp` calling C++ softfloat directly. **0 frames.** | `emit_f32_binop_softfloat` emits direct `callq *%rax` without touching `%ebx`. **0 frames.** | `eos-vm-oc.hpp:341`: `is_injected == true` **skips** depth check! **0 frames.** | **Yes** (`wasm_config_tests.cpp:1067-1076`) |
| **`start` function** | `initialize()` runs `execute_start()` (`_as` unwinds to 0 via `scope_guard`), then `apply()` starts at depth 0. | `execute_start()` runs with `%ebx = D`, returns; `apply()` starts fresh with `%ebx = D`. | `executor.cpp:254-265`: `start_func()` runs with `D+1`, returns to `D+1`, then `apply_func()` runs. | **Yes** |
| **Host call re-entry (`send_inline`)** | **No synchronous re-entry.** `send_inline` appends to `apply_context::_inline_actions`; `apply_context::exec()` (`apply_context.cpp:215-226`) executes them *after* `apply()` returns with a fresh WASM call stack (separately bounded by `max_inline_action_depth = 4`). | Same (no synchronous re-entry). | Same (no synchronous re-entry). | **Yes** |
| **`env.eosio_exit` at depth `D`** | Pushes frame #`D+1` -> **TRAPS (`wasm_execution_error`)** instead of clean exit! | `decl %ebx` (`1 -> 0`) -> **TRAPS (`wasm_execution_error`)** instead of clean exit! | **DIVERGENCE BUG!** `eos-vm-oc.hpp:394` skips `fn<>` wrapper; `executor.cpp:82-88` calls `siglongjmp(..., EOSVMOC_EXIT_CLEAN_EXIT)` **without checking depth** -> **CLEAN EXIT!** | **NO — Real `eos-vm-oc` bug!** |
| **Small const-size `env.memcpy` (1–128 B) at depth `D`** | Pushes frame #`D+1` -> **TRAPS (`wasm_execution_error`)**. | `decl %ebx` (`1 -> 0`) -> **TRAPS (`wasm_execution_error`)**. | **DIVERGENCE BUG!** `LLVMEmitIR.cpp:721-739` + `intrinsic.hpp:28-29` inlines load+store + `eosvmoc_internal.check_memcpy_params` (`executor.cpp:124-139`) **without checking depth** -> **SUCCEEDS!** | **NO — Real `eos-vm-oc` bug!** |

*(Bonus latent `eos-vm-oc` bug found during audit: `wasm_eosio_injection.hpp:275` maps `f32.convert_s/i64` to `"_eosio_i64_f32"` instead of `"_eosio_i64_to_f32"` (`eos-vm.cpp:423`, `intrinsic_mapping.hpp:250`), causing `eos-vm-oc` compilation to abort with `std::out_of_range` and fall back to baseline whenever a contract uses `f32.convert_s/i64`!)*

**Concrete Recommendation for Q7 (Fixing the Draft's Rewriter):**
- Match `eos-vm` interpreter/JIT semantics (which are the consensus reference): **every WASM function entry AND every contract-callable `env.*` host call consumes 1 frame**, with total live depth `<= max_call_depth` (`apply` = depth 1, so `max_call_depth = 251` permits 250 nested WASM calls or 249 nested WASM calls + 1 `env.*` call).
- **Do NOT** instrument injected SoftFloat helpers (neither host calls nor injected internal WASM SoftFloat functions) with depth increments/checks.
- **Implementation pattern:** Inject a single mutable `i32` global `$__call_depth` initialized to `0` (or passed via store/host):
  1. On every original WASM function entry: `depth += 1; if depth > max_call_depth { unreachable };` and `depth -= 1` before every return (using a wrapper or `return` rewrite / `try`-free block structure). Note: read `max_call_depth` from an imported/injected global or runtime parameter set per-`apply()` because `wasm_config.max_call_depth` is mutable by governance and **must NOT be baked into compiled code** (`wasm_config_tests.cpp:1043-1049`: *"The depth should not be cached"*!).
  2. Inside every `env.*` host function trampoline (including `eosio_exit` and `memcpy`), check `if current_depth >= max_call_depth { trap }` (or wrap `call $env_import` sites in the rewriter with `if depth >= max_call_depth { unreachable }`, which also avoids reading a WASM global from Rust on every host call — **much faster!**).
  3. On `start` execution, `$__call_depth` returns to `0` before `apply` runs.

---

### Q17: Is `(vm_type, vm_version)` on `setcode` the right hook for execution profiles, or are there hidden gotchas?

**Verdict: [Verified] Yes — it is already plumbed through chainbase, snapshots, SHiP, `apply_context`, and `get_code_hash` — BUT Spring contains FIVE concrete bugs/omissions and FOUR ecosystem/governance gotchas that must be addressed before enabling any non-`(0,0)` profile.**

**What is ALREADY wired cleanly in `spring` [Verified]:**
- `setcode` action struct & ABI (`contract_types.hpp:27-28, 158`, `eosio_contract_abi.cpp:150-151`): carries `uint8_t vmtype`, `uint8_t vmversion`.
- Chainbase storage (`code_object.hpp:17-31`, `account_object.hpp:64-65, 109`): both `code_object` and `account_metadata_object` store `uint8_t vm_type = 0, vm_version = 0`, and `code_index::by_code_hash` is a composite unique key `(code_hash, vm_type, vm_version)`.
- Portable snapshots & `integrity_hash` (`controller.cpp:57, 66, 2308-2575`): serialize `account_metadata_object` and `code_object` via `FC_REFLECT`, preserving `vm_type` and `vm_version` byte-for-byte.
- State History Plugin (SHiP) (`state_history/serialization.hpp:204-205, 214-215`, `create_deltas.cpp:45-46`, `abi.cpp:267-268, 289-290, 725`): serializes `vm_type` and `vm_version` on both `account_metadata` and `code`, diffs them in `include_delta`, and keys SHiP's `code` table on `["vm_type", "vm_version", "code_hash"]`.
- `apply_context` & `get_code_hash` intrinsic (`apply_context.cpp:107, 234-252`, `authorization.cpp:28-54`): passes `(code_hash, vm_type, vm_version)` to `wasm_interface::apply` and exposes them to contracts via `get_code_hash`.

**Hidden Consensus, Bug, and Tooling Gotchas Found in `spring` [Verified]:**
1. **Consensus bug in `setcode` duplicate-code check (`eosio_contract.cpp:158`):**
   `EOS_ASSERT( old_code_entry.code_hash != code_hash, set_exact_code, "contract is already running this version of code" );`
   This checks **only `code_hash`**, ignoring `vm_type` and `vm_version`! Deploying identical WASM bytecode under a new profile (e.g., migrating `(0,0)` -> `(0,1)`) fails with `set_exact_code` unless the contract clears code first or the enabling protocol feature fixes the check to `old_code_entry.code_hash != code_hash || old_code_entry.vm_type != act.vmtype || old_code_entry.vm_version != act.vmversion`.
2. **Hardcoded zero asserts & missing `validate()` dispatch (`eosio_contract.cpp:136-137, 145`, `wasm_interface.cpp:52`):**
   `setcode` unconditionally asserts `act.vmtype == 0` and `act.vmversion == 0`, and `wasm_interface::validate(control, code)` does not accept `(vmtype, vmversion)` at all.
3. **Two latent bugs in Spring's `eos-vm-oc` (`eos-vm-oc.cpp:58`, `code_cache.cpp:194, 245`, `wasm_interface_private.hpp:150, 234, 248`):**
   - `eosvmoc_runtime::instantiate_module` passes **`vm_type`** into the `_vm_version` parameter (`return std::make_unique<eosvmoc_instantiated_module>(code_hash, vm_type, *this);`)!
   - `eos-vm-oc`'s `code_cache` hardcodes `vm_type = 0` when looking up `code_object` (`boost::make_tuple(code_id, 0, vm_version)`) and omits `vm_type` from `code_descriptor` and `code_tuple` entirely. (Matters if Spring ever adds a new profile alongside the Rust node.)
4. **Broken `chain_plugin` HTTP API lookups (`chain_plugin.cpp:2363, 2399`, `chain_plugin.hpp:1060-1070`):**
   `get_code` and `get_raw_code_and_abi` query `d.get<code_object, by_code_hash>(accnt_metadata_obj.code_hash)` using only `code_hash` instead of `(code_hash, vm_type, vm_version)`! And none of `get_code`, `get_code_hash`, `get_raw_code_and_abi`, or `get_account` return `vm_type` or `vm_version` in JSON.
5. **Single global `wasm_config` (`global_property_object.hpp`):**
   Chain state stores only **one** `wasm_config` struct (`set_wasm_parameters_packed`). If profile `(0, 1)` introduces different limits (e.g., native stack bytes or higher table/memory caps) while `(0, 0)` still needs its legacy limits, governance either needs versioned/per-profile parameter IDs (`set_parameters_packed`) or fixed spec limits for `(0, 1)`.
6. **Permanent support obligation & trust model:**
   Any account can call `setcode` with any activated `(vmtype, vmversion)` without special privilege. Once enabled on a chain, every node must support that profile's semantics forever.
7. **On-chain contract assumptions (`get_code_hash`):**
   Contracts calling `get_code_hash` (`authorization.cpp:28-54`) receive `(struct_version, code_sequence, code_hash, vm_type, vm_version)`. Existing multisig/audit contracts that hash or assert `vm_type == 0 && vm_version == 0` could reject accounts upgraded to `(0, 1)`.
8. **Tooling & SDKs:** `cleos`, Wharfkit, eosjs, CDT, and block explorers hardcode `vmtype=0, vmversion=0` in `setcode` transactions and will need updates to deploy non-`(0,0)` contracts.
9. **Protocol-upgrade scope:** On an **existing** Antelope chain, activating `(0, 1)` requires a coordinated protocol feature implemented in **both** Spring C++ and the Rust node; the Rust node cannot activate it unilaterally. On a **new** chain, `(0, 1)` can be enabled at genesis (and `(0, 0)` disabled in `setcode`).

**Why it was left unused:** Historically EOSIO planned `vm_type` for distinct VMs (0 = WASM, 1 = EVM/etc.) and `vm_version` for WASM ABI/spec revisions, but every post-genesis change (`CONFIGURABLE_WASM_LIMITS2`, `CRYPTO_PRIMITIVES`, `BLS_PRIMITIVES2`) was delivered via global protocol features + `whitelisted_intrinsics` instead — avoiding multi-profile maintenance in `eos-vm` and `eos-vm-oc`.

**Recommendation:** **Keep `(vm_type, vm_version)` as the profile hook** (`(0, 0)` = legacy Antelope WASM, `(0, 1)` = modern deterministic WASM profile, reserving `vm_type > 0` for non-WASM VMs). Fix `setcode`'s `set_exact_code` check and `chain_plugin` lookup/JSON responses in the Rust node (and upstream Spring if ever activated on existing chains).

---

## 3. Live Fact-Check of External WASM Engines, Copy-and-Patch, and SoftFloat (2026-12-01)

### 3.1 Wasmtime & Winch & Cranelift

| Draft Claim | Verification Result | Status & Evidence |
| :--- | :--- | :--- |
| Wasmtime latest is v51 | **v51.0.0** released 2026-11-20. | **[Verified]** [github.com/bytecodealliance/wasmtime/releases](https://github.com/bytecodealliance/wasmtime/releases) |
| Winch x86-64 and aarch64 support | Winch is **Tier 1** compiler; `aarch64` Core Wasm support landed in Wasmtime 35 and is marked *"complete for Core Wasm"* (`[^c]`), with `aarch64-unknown-linux-gnu` at **Tier 2** (missing only continuous fuzzing vs. Tier 1 `x86_64-unknown-linux-gnu`). On `aarch64`, Winch supports MVP + `mutable-globals`, `sign-extension-ops`, `nontrapping-float-to-int-conversion`, `multi-value`, `bulk-memory`, `simd`, `tail-call`, `extended-const`, `memory64`, `multi-memory`, `component-model`; does **NOT** support `reference-types` (except `externref`), `relaxed-simd`, `threads`, `function-references`, `gc`. | **[Verified — Precision added]** `wasmtime v51.0.0` `docs/stability-tiers.md` |
| **"Docs say epochs are incompatible with Winch while code appears to support them"** | **RESOLVED DIRECTLY FROM v51.0.0 SOURCE:** `crates/wasmtime/src/config.rs` doc comment on `epoch_interruption` still says *"not compatible with the Winch compiler"* (**stale doc**). In code, `crates/winch/src/builder.rs::set_tunables` **accepts** `tunables.epoch_interruption`, and `winch/codegen/src/codegen/mod.rs::maybe_emit_epoch_check` emits the epoch load/compare/builtin-call in both function prologues and `winch/codegen/src/visitor.rs::visit_loop`. **Caveat:** `tests/all/epoch_interruption.rs` has **zero** Winch test cases, so runtime verification on x86-64 and aarch64 in Phase 0 is still required! | **[Verified in source / Needs Phase 0 runtime test]** `wasmtime v51.0.0` `crates/wasmtime/src/config.rs`, `crates/winch/src/builder.rs`, `winch/codegen/src/codegen/mod.rs`, `winch/codegen/src/visitor.rs` |
| Winch hidden requirements (omitted from draft) | `crates/winch/src/builder.rs::set_tunables` **hard-requires** `signals_based_traps = true` and `table_lazy_init = true` (rejects disabling either), and rejects `debug_native`/`debug_guest`. Also, `cranelift_nan_canonicalization(true)` **IS** supported by Winch on both x86-64 and aarch64 (`builder.rs::set`, `visitor.rs::maybe_canonicalize_nan`, `isa/aarch64/masm.rs`). | **[Verified — Important addition]** `wasmtime v51.0.0` `crates/winch/src/builder.rs`, `winch/codegen/src/isa/aarch64/masm.rs` |
| Two batches of critical Wasmtime advisories in 2026 | Confirmed: **(1) April 9, 2026** — 12 advisories, 2 Critical sandbox escapes, mostly in **Winch** (plus Cranelift & Component Model; 11 of 12 found by LLM multi-agent audit; fixed in 43.0.1/42.0.2/36.0.7/24.0.7). **(2) October 2026** — 2 Critical (CVSS 9.9) **Cranelift** sandbox escapes: `CVE-2026-115889` (24-bit SSA value-index overflow, all archs) and `CVE-2026-115893` (ARM64 `br_table` branch-reach overflow; fixed in 50.0.0/49.0.4/48.0.7/36.0.19). Plus Nov 2026 WASI/GC advisories (`GHSA-5m8g-xhq4-4h93` in v51.0.0). | **[Verified]** Bytecode Alliance security advisories (Apr & Oct 2026), NVD/Rapid7/SOCRadar |
| Wasmtime security policy does not treat in-sandbox wrong results as vulnerabilities | Confirmed verbatim in Wasmtime's security policy (`docs.wasmtime.dev/security-what-is-considered-a-security-vulnerability.html`): wrong results/miscompilations that stay inside the sandbox — **and compile-time infinite loops/DoS** — are explicitly **not** security bugs. | **[Verified]** Wasmtime `SECURITY.md` & security docs |
| AOT artifacts tied to one Wasmtime version | Confirmed: `Module::deserialize` is `unsafe`, requires the **exact same Wasmtime version** and bit-for-bit identical `Config` + target CPU feature flags. Must store a manifest/fingerprint hash alongside cached `.cwasm` files and never deserialize untrusted bytes. | **[Verified]** Wasmtime `Module::deserialize` docs |
| Static musl targets are Tier 3 | Confirmed: `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` are **Tier 3** (missing CI testing and full-time maintainer), and `docs/stability-tiers.md` footnote `[^4]` notes MUSL binaries are dynamically linked, not static. | **[Verified]** `wasmtime v51.0.0` `docs/stability-tiers.md` |
| NEAR's move to Wasmtime + Winch & Cranelift compile DoS | Confirmed (Near One blog, July 1, 2026): NEAR replaced NearVM (Wasmer fork) with Wasmtime + Winch after testing Cranelift (~20x slower compilation, adversarial worst-case compile time of **`7.6 seconds`** on Cranelift vs. **`36 ms`** on Winch, exacerbated by `finite-wasm`'s up to 8.5x code inflation; NEAR also hit a nested Rayon-on-Rayon work-stealing deadlock during parallel compilation). Shadow traffic showed median call latency drop from ~2ms to ~500µs and p99 from ~100ms to ~20ms. | **[Verified: 7.6 s Cranelift vs. 36 ms Winch]** `blog.nearone.org/research/2026/07/01/replacing-nears-contract-vm-with-wasmtime.html` |

### 3.2 `wasmi`

| Draft Claim | Verification Result | Status & Evidence |
| :--- | :--- | :--- |
| `wasmi` 2.0 (mentions `2.0.2` miscompilations) | Latest release is **`v2.0.4`** (2026-11-28), after `v2.0.0` (2026-09-01), `v2.0.1` (2026-11-18), `v2.0.2` (2026-11-19), `v2.0.3` (2026-11-24). | **[Partially Outdated]** `github.com/wasmi-labs/wasmi/releases` |
| **"two audits"** for `wasmi 2.0` | **MISLEADING!** The Runtime Verification (Stellar) and SRLabs (Parity) audits were on pre-2.0 architectures. **`wasmi 2.0.0` (Sept 2026) completely replaced the IR and executor (`#1655`).** Proof: SRLabs and others reported **3 miscompilations** + segfault + UAF + `call_indirect` bypass fixed in `v2.0.2` (`#2106, #2108, #2109, #2099, #2103, #2113`), **SIMD memory-unsafe execution** fixed in `v2.0.3` (`#2126`), and **active element segment check + 6x memory blowup DoS** fixed in `v2.0.4` (`#2129, #2130`)! | **[Refuted / Overstated]** `wasmi` `v2.0.0`–`v2.0.4` GitHub release notes |
| Fuel only, no epochs; frame-count recursion limit; ~5–10x slower | Confirmed: **no epoch interruption** (only `Config::consume_fuel`, now stable in 2.0); `wasmi` 2.0 is ~2.2x faster than 1.x (~5–10x slower than optimizing JITs); supports Wasm deterministic profile, feature switches, and frame-depth recursion limit. | **[Verified]** `wasmi` 2.0 blog & docs.rs |

### 3.3 Wasmer & Singlepass

| Draft Claim | Verification Result | Status & Evidence |
| :--- | :--- | :--- |
| Wasmer 7.5; >20 advisories in Oct–Nov 2026, many Singlepass miscompiles, one with native code execution on a chain | **100% VERIFIED — and actually WORSE than stated!** Live GitHub API query on `wasmerio/wasmer` returns **24 security advisories published between 2026-10-08 and 2026-11-30** (10 published on 2026-11-30 alone!), including 12+ Singlepass defects: **`GHSA-v2h8-j899-r676` (Critical, 2026-11-02)** (*Singlepass implicit-else miscompilation allows native stack corruption* — the exact bug behind CosmWasm **`CWA-2026-006`** native code execution on-chain!), **`GHSA-xv44-vp5v-pq59` (High, 2026-11-30)** (*x86_64 dynamic 0-page memory skips bounds check*), **`GHSA-mpfj-qrfx-gvwq` (High, 2026-11-30)** (*missing stack probe*), **`GHSA-w8cf-q8hp-4933` (Medium, 2026-11-30)** (*Singlepass compile-time DoS*), plus x86_64/aarch64/riscv64 miscompiles. | **[Verified]** `api.github.com/repos/wasmerio/wasmer/security-advisories`, CosmWasm `CWA-2026-006` |
| **Omitted disqualifier: License** | Starting with **Wasmer 6.0 (April 2025)**, `wasmer-compiler-singlepass` moved to **BUSL-1.1 (Business Source License 1.1)**, prohibiting free production use without paid Wasmer sponsorship (4-year delay to MPL 2.0). | **[Verified — Major omission in draft]** Wasmer 6.0 release announcement & `wasmer-compiler-singlepass` LICENSE |

**Verdict on Wasmer exclusion:** **Categorically sound on both security and licensing grounds.**

### 3.4 Copy-and-Patch Compilation & CPython PEP 744

| Draft Claim | Verification Result | Status & Evidence |
| :--- | :--- | :--- |
| Xu & Kjolstad (2021) benchmarks (6.5x lower startup than Liftoff, +39% CoreMark, +63% PolyBenchC) | Confirmed from OOPSLA 2021 paper (4.9x–6.5x faster compile, 39%–63% faster execution vs. V8 Liftoff on WASM 1.0). | **[Verified]** Xu & Kjolstad, OOPSLA 2021 (`arxiv:2011.13127`) |
| CPython JIT (PEP 744) cited as production precedent; no Rust production WASM engine uses it | **MAJOR CORRECTION:** CPython's copy-and-patch JIT achieved only ~4–8% macro-benchmark gains while creating severe maintenance, debugging, safety, and platform-parity friction. In June 2026 the Python Steering Council froze JIT work; on **2026-10-19** the maintainers **withdrew PEP 836**, and CPython's copy-and-patch JIT is **slated for removal from mainline in Python 3.16**. No production Rust WebAssembly engine uses copy-and-patch. | **[Refuted as positive precedent]** LWN / Python Steering Council / PEP 836 withdrawal (Oct 2026) |

### 3.5 SoftFloat 3e (`8086-SSE`) in Rust

- **Existing crates surveyed [Verified]:**
  - `softfloat-wrapper` (MIT/Apache-2.0, crates.io): wraps `softfloat-sys` (C Berkeley SoftFloat 3e) and explicitly exposes the `8086-SSE` feature — **ideal as the C FFI test oracle**, NOT a pure-Rust runtime dependency.
  - `softfloat-c` (GitHub): `c2rust`-translated SoftFloat 3e (unsafe C-style Rust, targets `8086`, not idiomatic or audited for `8086-SSE` + Antelope `f128`).
  - `softfloat-pure` (MIT, GitHub): pure-Rust `no_std`/`const` port of SoftFloat 3e, primarily targeting RISC-V specialization (different NaN rules: RISC-V uses canonical positive quiet NaN `0x7FC00000`, NOT `8086-SSE` negative default NaN `0xFFC00000` + payload propagation!).
  - `swfp`, `machina-softfloat`, `const_soft_float` (crates.io): generic IEEE-754 crates; do not implement Berkeley SoftFloat 3e `8086-SSE` NaN propagation + `f128` + Antelope's `softfloat.cpp` quirks.
- **Verdict:** The draft's conclusion (*"no maintained pure-Rust port of SoftFloat 3e with Antelope's configuration exists"*) is **[Verified]**. Writing a clean, `no_std`, stateless pure-Rust port of the exact SoftFloat 3e `8086-SSE` subset (`f32`, `f64`, `f128`, `init_detectTininess = afterRounding`, fixed `round_near_even`) + Antelope's `softfloat.cpp` wrappers + `libraries/builtins/*.c` helpers — verified exhaustively with Berkeley **TestFloat** and differential fuzzing against `AntelopeIO/berkeley-softfloat-3` via C FFI (**BSD-3-Clause**, fully compatible with MIT/Apache-2.0 test harnesses, unlike `eos-vm`'s copyleft license!) — is **the right strategy** (~3,500–5,000 LOC of pure integer Rust, zero C runtime dependency, dual-targetable to both native host and `wasm32-unknown-unknown`!).
- **Alignment on `eos-vm` FFI (Draft line 194 / Q3):** Consistent with reports `03` and `04`, do **not** link `eos-vm` in-process as an interim Rust runtime or in-process test crate (`EOS VM LICENSE V1.0` Clause 3 copyleft + C++ exception/timer impedance); keep `eos-vm` / `nodeos` strictly **out-of-process** over IPC/subprocess as a black-box conformance oracle, and start Phase 2 directly on the Rust runtime (`wasmi` / Wasmtime).

---

## 4. Explicit Answers & Recommendations for Reviewer Questions (Q5–Q8, Q14–Q17)

### Q5: Is rewriting float operators into soft-float calls acceptable for performance, given that `eos-vm-oc` does the same?

**Verdict: [Refuted premise] Naive host-call rewriting is NOT comparable to `eos-vm-oc` and risks a 3x–10x slowdown on float-heavy contracts. Instead, inject *pure-WASM integer SoftFloat functions* + inline bitwise ops!**

| Architecture | Call Overhead / Op | Inlining & Optimizations | Engine Portability | sNaN ABI Safety | Complexity / Maintenance |
| :--- | :---: | :--- | :--- | :--- | :--- |
| **A. Wasmtime Host-Call Rewriting** *(draft proposal)* | **~20–50 ns** (Wasmtime trampoline + `VMStoreContext` save/restore; **50–150 ns** in `wasmi`) | None (opaque host boundary blocks Cranelift inlining, CSE, LICM) | High (any engine) | Medium (must pass `u32`/`u64`, not `f32`/`f64`, to avoid ABI sNaN quieting) | Low (good for Week-1 correctness prototype only) |
| **B. Injected Pure-WASM SoftFloat + Inline Bitwise Ops** *(recommended)* | **~0.5 ns** for `abs`/`neg`/`copysign` (6 ops inlined); **~1–3 ns** for WASM-to-WASM `call` (52 ops); **0 ns** when Cranelift inlines! | **Full Cranelift optimization & inlining** (`Config::compiler_inlining(Inlining::Yes)`) — can beat `eos-vm-oc`! | **100% engine-agnostic** (Winch, Cranelift, `wasmi`, any future engine!) | **Perfect** (all values stay `i32`/`i64` bit patterns inside WASM!) | Low–Medium (compile the **same** `no_std` Rust SoftFloat crate to `wasm32-unknown-unknown`; inject only opcodes actually used by the module; skip call-depth instrumentation on injected helpers) |
| **C. Forked Wasmtime Engine Libcalls** | ~3–8 ns (similar to `eos-vm-oc` `call *%gs`) | None across libcall boundary | **None** (locks into permanent Wasmtime/Winch/Cranelift fork) | High | **Very High** (breaks fast security upgrades on Wasmtime CVEs!) |

**Why Approach B works cleanly on Antelope [Verified]:**
- Verified across all of `spring/libraries\chain` and `libraries/builtins`: Antelope **never** changes `softfloat_roundingMode` (always `round_near_even`) and **never** reads `softfloat_exceptionFlags`. All 58 injected float ops are **100% pure stateless integer functions** (only the 8 `trunc_i*` ops can trap, which becomes plain WASM `unreachable`).
- Rewriting runs *after* `setcode` validation (during compilation/instantiation), so injected internal functions do not trip `max_module_bytes` or `max_section_elements`.
- Because injected SoftFloat helpers are internal functions **exempt** from the injected call-depth counter, they automatically satisfy `depth_assert_wasm_float` (`wasm_config_tests.cpp:1067-1076`).
- **Phase 0 Experiment:** Benchmark Approach A vs. Approach B against `eos-vm-jit` and `eos-vm-oc` on real mainnet blocks containing float-heavy contracts (`eosio.system` voting/REX, AMMs, synthetic `f64` loops). Use Approach A only as an initial correctness harness if desired, and adopt Approach B for production.

---

### Q6: Reference interpreter: adopt `wasmi`, or write a small one of our own that mirrors `eos-vm`'s structure?

**Verdict: Adopt `wasmi` (pinned to `>= 2.0.4`) for Phase 0–2 velocity, *NOT* as an unverified "bug-free oracle" — OR reconsider a small custom MVP interpreter (~3–5k LOC) if negative `memory.grow` and deadline interruption prove awkward in `wasmi`.**

**Trade-offs:**
- **`wasmi` (`v2.0.4`) Pros:** Zero initial implementation cost; ~2.2x faster than `wasmi 1.x`; built-in feature toggles and frame-count recursion limit; actively fuzzed and patched rapidly by SRLabs / Parity / Stellar.
- **`wasmi` (`v2.0.4`) Cons (Refuting Draft Over-Optimism):**
  1. **No epoch interruption (`wasmi` is fuel-only):** The draft's claim *"the interpreter checks the clock between slices of work"* (line 167) requires configuring `wasmi` with fuel + resumable calls (`call_resumable`) and refilling fuel slices while polling `Instant::now()` — adding fuel overhead (~15–25%) and resumable-call complexity (`v2.0.2` literally had a UAF in `TypedResumableCallOutOfFuel`, `#2103`!).
  2. **Brand-new 2.0 core is NOT battle-tested yet:** `v2.0.0` (Sept 2026) rewrote the core from scratch (`#1655`), with 3 miscompilations in `v2.0.2`, SIMD memory unsafety in `v2.0.3`, and instantiation bugs in `v2.0.4`. Treating `wasmi 2.0` as an infallible "correctness tier" today is unjustified.
  3. **Cannot natively shrink linear memory on negative `memory.grow`**, nor replicate `eos-vm`'s exact trap precedence without extra rewriter work.
- **Small Custom MVP Interpreter (~3,000–5,000 LOC of safe Rust) Pros:**
  1. WebAssembly 1.0 MVP has only ~172 opcodes (and with Approach B or direct SoftFloat calls, float opcodes call our Rust SoftFloat crate directly with **zero rewriting**!).
  2. Native support for Antelope's **exact** frame counter (WASM + `env.*` calls), **negative `memory.grow` shrinking**, **cheap atomic deadline/epoch check on back-edges**, and **zero third-party miscompilation risk** from post-MVP complexity (no SIMD, no multi-value, no tail calls, no GC).
  3. **True N-version diversity:** Wasmtime (Winch/Cranelift) + our tiny clean-room MVP interpreter gives far stronger differential-testing diversity than two complex multi-proposal engines.
- **Concrete Recommendation:** Start Phase 0–1 with **`wasmi` (`>= 2.0.4`, MVP-only features, no SIMD/tail-call/multi-value)** to get differential testing running in days, **and** scope a ~3–5k LOC custom MVP interpreter for Phase 3 if (a) negative `memory.grow` appears on-chain or in conformance tests, or (b) `wasmi` 2.0 continues experiencing core miscompilations. Never market `wasmi 2.0` as "two-audit proven" until a post-2.0 audit is published.

---

### Q7: Is the frame counter's meaning identical in the three existing runtimes?

*(Answered in full in Section 2 above.)*  
**Short Verdict:** **Identical** for WASM calls, indirect calls, `start`, `env.*` host calls (which **do** count as 1 frame!), and SoftFloat ops (which **do not** count) — **except** for two real `eos-vm-oc` bugs where `env.eosio_exit` and const-size (1–128 B) `env.memcpy` skip the depth check at depth `D`. The Rust rewriter **must** enforce call depth on both WASM function entries and `env.*` host calls, while excluding injected SoftFloat helpers and reading `max_call_depth` dynamically per `apply()`.

---

### Q8: Are there deployed contracts that only load because of the parser relaxations?

**Verdict: [Unverified / Needs Chain Census — AND narrowed by our C++ finding!]**

Because `CONFIGURABLE_WASM_LIMITS2` disabled **all four** parser relaxations at `setcode` (`wasm_interface.cpp:55-58`), **no contract deployed after `CONFIGURABLE_WASM_LIMITS2` activation can use any of the 4 relaxations.** Only contracts deployed **before** `CONFIGURABLE_WASM_LIMITS2` that are still active in current chain snapshots could depend on the **3** execution-time relaxations (`allow_u32_limits_flags`, `allow_invalid_empty_local_set`, `allow_zero_blocktype`). Furthermore, **`allow_code_after_function_end` is `false` at execution in `apply_options` (`eos-vm.cpp:117`)**, meaning **no executable contract on any chain can depend on `allow_code_after_function_end`**!

- **Actionable Phase 0 Census:** Extract every `code_object` from current snapshots of EOS/Vaulta, Telos, Alcor (active Savanna chains), plus WAX and Libre (still Legacy DPoS as of 2026-12-01, but valuable for historical bytecode coverage — using existing `hyperion-tools/snapshot-load`), and run a 200-line Rust `wasmparser` script testing:
  1. Which active contracts fail strict WebAssembly 1.0 MVP validation, and on which exact relaxation (`u32` limits flags, invalid empty local set, zero blocktype, exported mutable globals, non-standard custom sections).
  2. Which active contracts contain **any** float opcodes (and frequency) or `memory.grow` with potentially negative operands!
- **Strategic payoff:** Implementing the 3 remaining execution relaxations in our own parser/normalizer takes <50 LOC and normalizes them into valid MVP bytes before handing the module to Wasmtime/wasmi (stripping invalid empty local sets, rewriting `0x00` blocktype to `0x40`, clamping `u32` limits flags to `0|1`) — so even if 1 historical contract on WAX or EOS uses them, supporting them cleanly costs almost nothing!

---

### Q14: Should the first release target the legacy profile `(0, 0)` only, or also define a modern profile `(0, 1)` for new chains?

**Verdict: Build the two-plug-point *abstraction* (`ExecutionProfile` + `WasmEngine` traits) in Release 1, but ship *only* profile `(0, 0)` in Release 1 — defer designing and standardizing `(0, 1)` until after `(0, 0)` achieves block/state equivalence.**

**Why:**
- Designing a new consensus execution profile `(0, 1)` is a **protocol-design and ecosystem-governance** task (CDT/Clang target flags, Rust/AssemblyScript contract SDKs, gas vs. wall-clock, host ABI versioning, conformance vectors for two profiles) — not an implementation detail.
- Mixing protocol invention with a clean-room consensus port violates the draft's own Non-Goal #2 (*"Changing consensus rules as part of the port"*), doubles the conformance-vector burden, and creates bike-shedding delays before a single block replays.
- Keeping the `ExecutionProfile` trait boundary clean from day 1 (`Profile::LegacyV0` behind `(vm_type=0, vm_version=0)`) gives 100% of the architectural optionality at ~0% schedule cost.

---

### Q15: For a new chain, is a single engine with new semantics the right choice, and which semantics?

**Verdict: Yes — for a greenfield chain, a single production engine (Wasmtime + Winch default, with optional Cranelift background tier or Cranelift-only behind out-of-process compile) using the WebAssembly Deterministic Profile (`DET`) + hardware floats with NaN canonicalization is the right design.**

**Recommended `(0, 1)` Modern Profile Specification (when ready post-Release 1):**
1. **Floats:** Hardware floats under the **WebAssembly Deterministic Profile (`DET`)** (`cranelift_nan_canonicalization(true)` — verified supported on **both** Cranelift and Winch on x86-64 and aarch64 in Wasmtime v51.0.0!). Eliminate SoftFloat entirely for WASM opcodes and drop `f128` (`__addtf3` etc.) from the `(0, 1)` import whitelist (or keep only if legacy `db_idx_long_double` compatibility is explicitly wanted; prefer fixed-point `i128` instead).
2. **WebAssembly Feature Set (strictly the Winch x86-64 + aarch64 intersection from Wasmtime v51.0.0 `stability-tiers.md`!):**
   - **Enable (all deterministic, Rust/Clang/LLVM emit them natively, Tier 1/2 across Winch x86-64 & aarch64 + Cranelift + wasmi):**
     - WebAssembly 1.0 MVP (strict — **zero** parser relaxations, **no** negative `memory.grow`!)
     - `mutable-globals`
     - `sign-extension-ops`
     - `nontrapping-float-to-int-conversion` (eliminates slow trap checks on `trunc_sat`!)
     - `multi-value`
     - `bulk-memory` (`memory.copy`, `memory.fill` — eliminates `env.memcpy`/`memmove`/`memset` host call overhead and aliasing quirks!)
     - `simd` (fixed-width 128-bit SIMD — **deterministic** with NaN canonicalization, supported by Winch on both x86-64 and aarch64; note AVX requirement on x86-64 Winch!)
     - `extended-const`
   - **Explicitly DISABLE:**
     - `relaxed-simd` (inherently non-deterministic; unsupported by Winch)
     - `threads` / atomics (non-deterministic; unsupported by Winch)
     - `gc`, `function-references`, `reference-types` (unsupported by Winch on aarch64; GC adds complex attack surface — note recent Wasmtime GC advisories!)
     - `exceptions` / `stack-switching` (unsupported or off-by-default in Winch)
     - `memory64` (unnecessary for 33 MiB–256 MiB contracts; doubles pointer overhead)
     - `tail-call` (optional — consider omitting initially to keep stack-depth accounting simple and avoid `wasmi` tail-call bug classes like `#2099`/`#2110`)
3. **Limits & Metering:**
   - Replace frame-count call depth with deterministic **WASM stack-height / value-stack metering** injected at validation/rewrite (as NEAR `finite-wasm` and Polkadot do) — eliminates native stack-frame variance while remaining 100% engine-independent.
   - Replace or supplement wall-clock `checktime` with **deterministic fuel/instruction metering** if the new chain wants fully objective CPU billing (otherwise keep Wasmtime epoch interruption).
4. **Still keep a second verification engine:** Even if nodes run a single production engine (Wasmtime + Winch), keep Cranelift and/or `wasmi` in CI differential fuzzing — recall Wasmtime's April & October 2026 critical codegen CVEs and its policy that in-sandbox miscompilations are not treated as security bugs!

---

### Q16: Is a copy-and-patch baseline compiler of our own worth owning, compared with adopting Winch?

**Verdict: NO — decisively adopt Wasmtime + Winch. Do NOT build or own a custom copy-and-patch compiler.**

| Dimension | Owning a Copy-and-Patch Compiler | Adopting Wasmtime + Winch |
| :--- | :--- | :--- |
| **Security & Sandbox Risk** | **Extreme.** You own 100% of W^X memory transitions, AArch64 I-cache invalidation (`IC IVAU`), stack probes, linear memory bounds checks, `br_table` reach limits, CFI, Spectre mitigations, and relocation patching across two ISAs. Recall Wasmer Singlepass (`GHSA-v2h8-j899-r676` / `CWA-2026-006`) and Wasmtime Winch (April 2026) both suffered critical sandbox escapes *despite* dedicated compiler teams and continuous fuzzing! | Backed by Bytecode Alliance + Fastly + Shopify + NEAR full-time compiler engineers, continuous OSS-Fuzz, coordinated CVE response, and proven on NEAR mainnet (since mid-2026). |
| **Build-Time Toolchain Violation** | **Directly contradicts Goal #4** (*"Few native dependencies: no pinned LLVM, one toolchain"*): generating copy-and-patch stencils requires Clang + LLVM at build time (pinned to specific LLVM flags/calling conventions like `preserve_none` / `ghccc` that break across LLVM upgrades!). | Pure `cargo build` (Rust toolchain only; zero LLVM/Clang dependency). |
| **x86-64 + aarch64 Stencils & Debugging** | Must maintain 2× ISA stencil sets, ELF/Mach-O relocation patchers (`R_AARCH64_ADR_PREL_PG_HI21`, `R_AARCH64_ADD_ABS_LO12_NC`, `R_AARCH64_JUMP26` ±128 MiB veneers!), DWARF unwind tables, and signal-handler PC mapping. | Winch already supports x86-64 (Tier 1) and aarch64 (Core Wasm complete, Tier 2 target), with built-in unwind info and trap tables. |
| **Real-World Precedent (2026)** | **CPython's PEP 744 copy-and-patch JIT was frozen (June 2026), PEP 836 withdrawn (Oct 2026), and scheduled for removal in Python 3.16** precisely due to maintenance burden, debugging friction, and platform parity costs! No production Rust WASM engine uses copy-and-patch. | NEAR replaced its bespoke single-pass NearVM with Wasmtime + Winch in mid-2026 specifically to escape the maintenance burden of owning a custom compiler. |
| **Performance** | Xu & Kjolstad (2021) is fast on CPU-bound CoreMark/PolyBenchC, **but** Antelope already has an out-of-process **Cranelift optimizing tier** for hot contracts — baseline compile speed and safety matter far more than baseline peak throughput! | Winch gives near-linear compile time (immune to Cranelift's compile-time DoS) while Cranelift handles peak throughput in the background. |

---

### Q17: Is `vm_type` and `vm_version` on `setcode` the right place to select a profile?

*(Answered in full in Section 2 above.)*  
**Short Verdict:** **Yes**, it is already stored in `code_object`, `account_metadata_object`, snapshots, SHiP, and `get_code_hash` — **provided** you fix `setcode`'s `set_exact_code` bug (`eosio_contract.cpp:158`), extend `wasm_interface::validate` to take `(vm_type, vm_version)`, fix `chain_plugin`'s single-key lookup (`chain_plugin.cpp:2363, 2399`) and JSON outputs, plan for per-profile `wasm_config`, and recognize that enabling a non-`(0,0)` profile on an existing chain is a coordinated protocol upgrade.

---

## 5. Overlooked WASM Consensus Risks & Edge Cases

The draft plan omits several subtle consensus-critical WebAssembly behaviors verified in `spring` and `wasmtime v51.0.0`:

1. **[CRITICAL — Showstopper] Negative `memory.grow` shrinks linear memory (`unittests/wasm_tests.cpp:2250`, `test_wasts.hpp:947-993`, `eos-vm:execution_context.hpp:118-131`, `gs_seg_helpers.c:18-57`).**
   - `memory.grow(-k)` shrinks linear memory by `k` pages (returning previous size, or `-1` if `cur - k < 0`), zeroes pages upon subsequent re-growth, and **traps** on subsequent load/store to shrunk addresses.
   - **Stock Wasmtime and `wasmi` cannot shrink linear memory.**
   - **Mitigation Options:**
     - *(Step 1 — Phase 0 census):* Check if any contract on live Antelope chains contains `memory.grow` with non-constant or negative operands.
     - *(Step 2 — Exact consensus solution for `(0,0)`):* In the rewriter, replace `memory.grow` with a helper/host call that tracks logical `current_pages`; on **positive** deltas, grow Wasmtime memory normally (capped by dynamic `wasm_config.max_pages` and module `max`); if a **negative** delta is ever executed at runtime (rare/adversarial), either: (a) use a custom Wasmtime `MemoryCreator` backed by `mmap`/`mprotect(PROT_NONE)` on the shrunk page tail (works seamlessly with Winch's `signals_based_traps = true`!), OR (b) immediately bail out and replay the action cleanly on a custom interpreter with exact shrinking semantics! Option (a) handles even `checktime_grow_memory` loops (`checktime_tests.cpp:481-505`) at native speed.
2. **[HIGH] Dynamic `wasm_config` limits (`max_pages`, `max_call_depth`) MUST NOT be baked into compiled artifacts (`wasm_config_tests.cpp:894-1078`).**
   - Governance can raise or lower `wasm_config.max_pages` and `wasm_config.max_call_depth` between blocks without re-deploying contracts!
   - Initial memory check (`starting_memory_pages <= config.max_pages`) must run on **every `apply()`** (`executor.cpp:181`, `eos-vm:execution_context.hpp`), and runtime `memory.grow` / call-depth checks must read the **current** `wasm_config` values from store state (e.g., Wasmtime `ResourceLimiter` + injected `max_call_depth` global updated before each `apply()`).
3. **[HIGH] `eosio_exit` inside the `start` function (`test_wasts.hpp:932`, `apply_context.cpp:108`).**
   - Calling `env.eosio_exit(code)` inside the module's `start` function must abort cleanly without executing `apply` and without failing the transaction (`wasm_exit` exception is caught and swallowed). In Wasmtime/`wasmi`, `start` runs inside `Instance::new()`, so the host wrapper for `eosio_exit` must attach a typed custom trap/error that `Instance::new()` recognizes as clean exit and short-circuits `apply()`.
4. **[HIGH] Float secondary index ordering (`-0.0` vs. `+0.0`) (`contract_table_objects.hpp:131-141`).**
   - `index_double_object` and `index_long_double_object` order keys using `f64_lt` / `f128_lt` (where `-0.0 == +0.0`, tie-breaking by `primary_key`), with NaN rejected by `is_nan_check`. **Never** use Rust's `f64::total_cmp` (which orders `-0.0 < +0.0` and would silently fork table iteration order!).
5. **[HIGH] Wasmtime multi-threaded `Engine` + `increment_epoch()` interference (`transaction_context.cpp:244-260`, `wasm_interface_private.hpp:265-274`).**
   - Spring runs read-only RPC transactions on worker threads concurrently with the main block-processing thread. In Wasmtime, `Engine::increment_epoch()` is **global to the `Engine`**. If a transaction's oneshot deadline timer bumps an `Engine` shared across threads, it could prematurely interrupt an unrelated thread's transaction!
   - **Fix:** Either give each execution thread its own `Engine` (sharing serialized `.cwasm` AOT bytes) or run a single high-resolution monotonic epoch ticker (e.g., 1 ms) and set each `Store`'s deadline to `current_epoch + ceil(remaining_ms)` (accepting <=1 ms subjective jitter on speculative/producer deadlines — validators have `explicit_billed_cpu_time == true` and do not arm wall-clock deadlines on block replay!).
6. **[MEDIUM] Active `data` and `elem` segment initialization & trap semantics (`eos-vm:execution_context.hpp`, `eos-vm:parser.hpp`, `wasmi v2.0.4 #2129`).**
   - Verify exact ordering when a module has out-of-bounds `data` or `elem` segments or a `start` function: in `eos-vm`, `elem` bounds are validated at parse time (`parser.hpp`), while `data` segment bounds against `memories[0].limits.initial` are checked during `reset()` *before* `start` runs (`execution_context.hpp`), and `max_linear_memory_init` (64 KiB) is checked at `setcode` (`parser.hpp`). Because Winch **requires** `table_lazy_init = true` (`crates/winch/src/builder.rs:58`), verify Wasmtime's lazy table initialization traps identically to `eos-vm` on malformed/overlapping element segments in pre-upgrade contracts!
7. **[MEDIUM] Deterministic OOM / native stack overflow (`wasmtime` `max_wasm_stack`).**
   - Wasmtime's default `max_wasm_stack` is 512 KiB. Under Antelope's `max_call_depth = 251` and `max_func_local_bytes = 8,192`, a worst-case legitimate contract can use `251 * 8 KiB = ~2.0 MiB` of locals/operands (or even more if governance raises `max_call_depth` to 1,024 as tested in `wasm_config_tests.cpp:538` -> **8+ MiB**!).
   - **Critical config rule:** If Wasmtime's native stack limit (`Config::max_wasm_stack`) is smaller than `max_call_depth * max_frame_bytes`, Wasmtime will trap on native stack exhaustion **before** the consensus `max_call_depth` limit is reached — causing a consensus split! Always size `max_wasm_stack` (and OS thread stack / fiber stack) strictly above `wasm_config.max_call_depth * worst_case_native_frame_size` (matching how `eos-vm-oc/stack.cpp:10` dynamically resizes its mmap'd execution stack to `max_call_depth * max_bytes_per_frame + 4 MiB`!).
8. **[MEDIUM] Float-to-int truncation & integer division/remainder corner cases (`softfloat.cpp:361-426`, `LLVMEmitIR.cpp:995-1069`).**
   - `f32/f64.trunc_s/u` traps on NaN and out-of-range values with exact open-interval bounds (`softfloat.cpp:363-425`: e.g., `f32_trunc_i32u` allows `(-1.0, 4294967296.0)`, so `-0.999f -> 0`, `-1.0f -> trap`). Our pure-WASM SoftFloat helpers (Approach B) must reproduce these exact comparisons and execute `unreachable` on overflow/NaN.
   - `i32/i64.div_s` traps on `INT_MIN / -1` and `/ 0`; `i32/i64.rem_s` returns `0` on `INT_MIN % -1` and traps on `% 0` (standard WebAssembly MVP — verified matched by Wasmtime and `wasmi`, and handled explicitly in `eos-vm-oc/LLVMEmitIR.cpp:995-1021`).
9. **[MEDIUM] `eos-vm` parser quirk: `max_func_local_bytes` counts `locals | stack`, NOT `params` (`eos-vm:parser.hpp`, `options.hpp`).**
   - Implementing the Rust validator from `interface.hpp:107`'s docstring (*"parameters and local variables"*) instead of `eos-vm:parser.hpp` (`max_func_local_bytes_flags = locals | stack`) will **reject valid contracts with many parameters** and **accept invalid contracts with deep operand stacks**!

---

## 6. Recommended Updates to Phase 0 Experiments

Amend the draft's Phase 0 experiment table (lines 181–190) with these concrete adjustments:

1. **Keep & expand the Chain Census:** Scan all active `code_object`s from snapshots across EOS/Vaulta, WAX, Telos, and Alcor for: (a) the 3 execution-time parser relaxations (`u32` limits flags, invalid empty local set, zero blocktype) + exported mutable globals, (b) float opcode density per contract/action, and (c) **any `memory.grow` instructions (especially dynamic/negative deltas)**.
2. **Upgrade the SoftFloat Benchmark (Q5):** Benchmark **both** Approach A (Wasmtime host calls) **and** Approach B (injected pure-WASM SoftFloat compiled from `no_std` Rust + inline bitwise `abs`/`neg`/`copysign`) on Winch and Cranelift (with `compiler_inlining(Inlining::Yes)`), comparing CPU time against `eos-vm-jit` and `eos-vm-oc`.
3. **Keep the Winch Epoch Interruption Test (both x86-64 AND aarch64):** Even though v51.0.0 code implements `maybe_emit_epoch_check` in Winch prologues and loops, upstream has zero tests for it in `tests/all/epoch_interruption.rs` — test tight infinite loops, deep recursion, and concurrent read-only threads under signal/timer-driven `increment_epoch()` on Linux x86-64 and aarch64.
4. **Replace Q7 "Is call depth identical?" experiment with a Conformance Test Vector:** Q7 is already answered from primary C++ source above (Section 2). Turn the 9 cases in our Q7 table (including `env.*` at depth `D`, float op at depth `D`, `start` function, dynamic `max_call_depth` change, and the `eos-vm-oc` `eosio_exit`/`memcpy` edge cases) directly into conformance fixtures.
5. **Add a Native-Stack Sizing Stress Test:** Verify Wasmtime Winch + Cranelift execute `wasm_config_tests.cpp:491-545` (`max_call_depth = 1024` combined with `max_func_local_bytes = 8192`) without hitting `max_wasm_stack` prematurely.
