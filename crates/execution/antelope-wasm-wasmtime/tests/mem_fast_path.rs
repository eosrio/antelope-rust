//! The in-module path for short `memcpy`/`memmove`/`memset` must be indistinguishable from the
//! host import. A direct call takes the fast path; the same call through the table does not.

use antelope_host::{HostRuntime, InMemoryHostBackend};
use antelope_primitives::{Checksum256, Name};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, TrapKind, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, RewrittenModule, ValidationMode, WasmConfig, WasmFrontend,
    whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{WasmtimeEngine, WasmtimeEngineConfig, WinchConfig};

const REGION: u32 = 192;
const PAGE: u32 = 65_536;
const START_PAGES: i32 = 2;

/// Pages for [`contract`] to grow by, taken from bits 16..24 of its first argument.
const GROW_FROM_ARGUMENT: &str =
    "(i32.and (i32.shr_u (i32.wrap_i64 (local.get $sel)) (i32.const 16)) (i32.const 255))";

/// `apply(op | indirect << 8 | region << 32, dst | src << 32, len)`: grows memory by `grow` pages
/// (`None`: no `memory.grow` in the module), fills `region`, makes one call, returns `region`.
fn contract(grow: Option<&str>) -> Vec<u8> {
    let grow = grow.map_or(String::new(), |pages| {
        format!("(drop (memory.grow {pages}))")
    });
    let call = |call: &str| {
        format!("(local.set $r ({call} (local.get $d) (local.get $s) (local.get $n)))")
    };
    let direct: String = ["$memcpy", "$memmove", "$memset"]
        .iter()
        .enumerate()
        .map(|(op, name)| {
            let call = call(&format!("call {name}"));
            format!("(if (i32.eq (local.get $op) (i32.const {op})) (then {call}))")
        })
        .collect();
    let indirect = "(local.set $r (call_indirect (type $mem) \
        (local.get $d) (local.get $s) (local.get $n) (local.get $op)))";
    wat::parse_str(format!(
        r#"(module
  (type $mem (func (param i32 i32 i32) (result i32)))
  (import "env" "memcpy" (func $memcpy (type $mem)))
  (import "env" "memmove" (func $memmove (type $mem)))
  (import "env" "memset" (func $memset (type $mem)))
  (import "env" "set_action_return_value" (func $return (param i32 i32)))
  (memory {START_PAGES})
  (table 3 3 funcref)
  (elem (i32.const 0) $memcpy $memmove $memset)
  (func (export "apply") (param $sel i64) (param $ptrs i64) (param $len i64)
    (local $region i32) (local $i i32) (local $op i32)
    (local $d i32) (local $s i32) (local $n i32) (local $r i32)
    {grow}
    (local.set $region (i32.wrap_i64 (i64.shr_u (local.get $sel) (i64.const 32))))
    (local.set $op (i32.and (i32.wrap_i64 (local.get $sel)) (i32.const 255)))
    (local.set $d (i32.wrap_i64 (local.get $ptrs)))
    (local.set $s (i32.wrap_i64 (i64.shr_u (local.get $ptrs) (i64.const 32))))
    (local.set $n (i32.wrap_i64 (local.get $len)))
    (loop $fill
      (i32.store8 (i32.add (local.get $region) (local.get $i))
        (i32.add (i32.mul (local.get $i) (i32.const 7)) (i32.const 3)))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $fill (i32.lt_u (local.get $i) (i32.const {REGION}))))
    (if (i32.and (i32.wrap_i64 (local.get $sel)) (i32.const 256))
      (then {indirect})
      (else {direct}))
    (if (i32.ne (local.get $r) (local.get $d)) (then (unreachable)))
    (call $return (local.get $region) (i32.const {REGION}))))"#
    ))
    .expect("valid wat")
}

fn rewrite(frontend: &WasmFrontend, wasm: &[u8]) -> RewrittenModule {
    frontend
        .validate_and_rewrite(
            Checksum256([7; 32]),
            wasm,
            ValidationMode::Setcode,
            &WasmConfig::default(),
            &whitelisted_intrinsics_for_mask(FEAT_ALL),
        )
        .expect("rewrite")
}

/// Runs `apply(args)` and returns its outcome and action return value.
fn apply<E: WasmEngine>(
    engine: &E,
    prepared: &E::Module,
    args: [u64; 3],
) -> (ExecutionOutcome, Vec<u8>) {
    let cfg = WasmConfig::default();
    let [receiver, code, action] = args.map(Name);
    let mut host = HostRuntime::new(InMemoryHostBackend::new(receiver));
    let invocation = ApplyInvocation {
        receiver,
        code,
        action,
        max_pages: cfg.max_pages,
        max_call_depth: cfg.max_call_depth,
        deadline_us: 10_000_000,
    };
    let outcome = engine
        .execute(prepared, &invocation, &mut host)
        .expect("execute");
    (outcome, host.backend().return_value.clone())
}

fn check<E: WasmEngine>(name: &str, engine: &E, frontend: &WasmFrontend, grow: Option<i32>) {
    let grow_const = grow.map(|pages| format!("(i32.const {pages})"));
    let module = rewrite(frontend, &contract(grow_const.as_deref()));
    let prepared = engine.prepare(&module).expect("prepare");
    let run = |op: u64, indirect: u64, region: u32, dst: u32, src: u32, len: u32| {
        let sel = op | (indirect << 8) | (u64::from(region) << 32);
        let ptrs = u64::from(dst) | (u64::from(src) << 32);
        apply(engine, &prepared, [sel, ptrs, u64::from(len)])
    };

    let (mut completed, mut trapped) = (0u32, 0u32);
    let mut compare = |op, region, dst, src, len| {
        let fast = run(op, 0, region, dst, src, len);
        let host = run(op, 1, region, dst, src, len);
        assert_eq!(
            fast, host,
            "{name} grow={grow:?} op={op} dst={dst} src={src} len={len}"
        );
        match fast.0 {
            ExecutionOutcome::Trapped(_) => trapped += 1,
            _ => completed += 1,
        }
    };
    let memory = PAGE * (START_PAGES + grow.unwrap_or(0)) as u32;
    let top = memory - REGION;
    for len in 0..=70 {
        // Apart, touching, overlapping either way, and equal pointers.
        for (dst, src) in [
            (100, 5),
            (5, 100),
            (0, len),
            (len, 0),
            (40, 43),
            (43, 40),
            (9, 9),
        ] {
            compare(0, 0, dst, src, len);
            compare(1, 0, dst, src, len);
        }
        for value in [0, 0x5A, 0xFFFF_FF80] {
            compare(2, 0, 11, value, len);
        }
        // Around the last byte of memory, as destination and as source, and far outside.
        for over in [0, 1, 2, 8] {
            let edge = memory - len + over;
            compare(0, top, edge, 0, len);
            compare(1, top, edge, 0, len);
            compare(2, top, edge, 0xA5, len);
            compare(0, 0, 0, edge, len);
        }
        compare(0, 0, u32::MAX - 3, 0, len);
        compare(0, 0, 0, u32::MAX - 3, len);
        compare(2, 0, u32::MAX - 3, 1, len);
    }
    assert!(completed > 1_000 && trapped > 500, "{completed} {trapped}");
}

/// An `apply` that grew memory leaves a pooled instance with more physical than logical memory.
/// The next `apply` on that instance must not reach the extra page through a short copy. Only with
/// software bounds: without them, and in wasmi, an instance that grew is not pooled.
fn check_reused_instance(name: &str, engine: &WasmtimeEngine) {
    let frontend = WasmFrontend::for_in_module_softfloat();
    let module = rewrite(&frontend, &contract(Some(GROW_FROM_ARGUMENT)));
    let prepared = engine.prepare(&module).expect("prepare");
    let run = |op: u64, indirect: u64, grow: u64, dst: u32, src: u32, len: u32| {
        let sel = op | (indirect << 8) | (grow << 16);
        let ptrs = u64::from(dst) | (u64::from(src) << 32);
        let result = apply(engine, &prepared, [sel, ptrs, u64::from(len)]);
        // One instance in the pool after every call: the next call reuses this one.
        assert_eq!(prepared.cached_instance_count(), 1, "{name}: not pooled");
        result
    };
    let end = PAGE * START_PAGES as u32;
    for len in [1, 2, 3, 4, 7, 8, 16, 17, 32, 33, 64] {
        // Wholly inside the extra page, and across the logical end of memory by one byte.
        for edge in [end, end + 100, end - len + 1] {
            for (op, dst, src) in [
                (0, edge, 0),
                (0, 0, edge),
                (1, edge, 0),
                (1, 0, edge),
                (2, edge, 0xA5),
            ] {
                let case = format!("{name} op={op} dst={dst} src={src} len={len}");
                let [direct, table] = [0, 1].map(|indirect| {
                    let grown = run(op, indirect, 1, dst, src, len);
                    assert_eq!(grown.0, ExecutionOutcome::Completed, "{case}: grown");
                    run(op, indirect, 0, dst, src, len)
                });
                assert_eq!(direct, table, "{case}: reused");
                assert!(
                    matches!(
                        direct.0,
                        ExecutionOutcome::Trapped(TrapKind::MemoryOutOfBounds { .. })
                    ),
                    "{case}: {:?}",
                    direct.0
                );
            }
        }
    }
}

/// `apply(indirect, frames, _)`: recurses until `frames` contract functions are on the stack, then
/// makes one 8-byte `memcpy`.
const DEPTH_CONTRACT: &str = r#"(module
  (type $mem (func (param i32 i32 i32) (result i32)))
  (import "env" "memcpy" (func $memcpy (type $mem)))
  (memory 1)
  (table 1 1 funcref)
  (elem (i32.const 0) $memcpy)
  (func $descend (param $indirect i32) (param $frames i32)
    (if (i32.gt_u (local.get $frames) (i32.const 1))
      (then (call $descend (local.get $indirect) (i32.sub (local.get $frames) (i32.const 1))))
      (else
        (if (local.get $indirect)
          (then (drop (call_indirect (type $mem)
            (i32.const 64) (i32.const 0) (i32.const 8) (i32.const 0))))
          (else (drop (call $memcpy (i32.const 64) (i32.const 0) (i32.const 8))))))))
  (func (export "apply") (param $indirect i64) (param $frames i64) (param i64)
    (call $descend (i32.wrap_i64 (local.get $indirect))
      (i32.sub (i32.wrap_i64 (local.get $frames)) (i32.const 1)))))"#;

/// The builtin counts as one more call level, on the fast path too.
fn check_depth_limit<E: WasmEngine>(name: &str, engine: &E, frontend: &WasmFrontend) {
    let wasm = wat::parse_str(DEPTH_CONTRACT).expect("valid wat");
    let prepared = engine.prepare(&rewrite(frontend, &wasm)).expect("prepare");
    let limit = WasmConfig::default().max_call_depth;
    for indirect in [0, 1] {
        let at_depth = |frames: u32| apply(engine, &prepared, [indirect, frames.into(), 0]).0;
        assert_eq!(
            at_depth(limit - 1),
            ExecutionOutcome::Completed,
            "{name} indirect={indirect}"
        );
        assert_eq!(
            at_depth(limit),
            ExecutionOutcome::Trapped(TrapKind::CallDepthExceeded { limit }),
            "{name} indirect={indirect}"
        );
    }
}

struct Engines {
    winch: WasmtimeEngine,
    cranelift: WasmtimeEngine,
    wasmi: WasmiEngine,
}

/// Runs `test` on a thread whose stack is large enough for the compiled engines, and checks that
/// neither of them handed a call over to wasmi.
fn with_engines(test: fn(&Engines)) {
    let cfg = WasmConfig::default();
    std::thread::Builder::new()
        .stack_size(WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024))
        .spawn(move || {
            let wasmi_cfg = WasmiEngineConfig {
                max_stack_frames: cfg.max_call_depth + WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM,
                ..WasmiEngineConfig::default()
            };
            let engines = Engines {
                winch: WasmtimeEngine::winch(&cfg).expect("winch"),
                cranelift: WasmtimeEngine::new(WasmtimeEngineConfig::cranelift_for(&cfg), &cfg)
                    .expect("cranelift")
                    .with_compiler_bin(env!("CARGO_BIN_EXE_antelope-cranelift-compiler")),
                wasmi: WasmiEngine::new(wasmi_cfg, &cfg).expect("wasmi"),
            };
            test(&engines);
            assert_eq!(engines.winch.stack_fallback_count(), 0);
            assert_eq!(engines.cranelift.stack_fallback_count(), 0);
        })
        .expect("spawn")
        .join()
        .expect("fast path matches the import");
}

#[test]
fn short_memory_calls_match_the_host_import() {
    with_engines(|e| {
        // What nodes run: no software bounds. A shrinking contract is retried with them.
        let native = WasmFrontend::for_native_compiled();
        for grow in [None, Some(0), Some(1)] {
            check("winch", &e.winch, &native, grow);
            check("cranelift", &e.cranelift, &native, grow);
        }
        let software = WasmFrontend::for_in_module_softfloat();
        for grow in [Some(0), Some(1), Some(-1)] {
            check("winch, software bounds", &e.winch, &software, grow);
            check("cranelift, software bounds", &e.cranelift, &software, grow);
            check("wasmi", &e.wasmi, &WasmFrontend::for_wasmi(), grow);
        }
    });
}

#[test]
fn a_reused_instance_does_not_reach_memory_grown_by_the_previous_apply() {
    with_engines(|e| {
        check_reused_instance("winch", &e.winch);
        check_reused_instance("cranelift", &e.cranelift);
    });
}

#[test]
fn a_short_memcpy_at_the_call_depth_limit_traps() {
    with_engines(|e| {
        for frontend in [
            WasmFrontend::for_native_compiled(),
            WasmFrontend::for_in_module_softfloat(),
        ] {
            check_depth_limit("winch", &e.winch, &frontend);
            check_depth_limit("cranelift", &e.cranelift, &frontend);
        }
        check_depth_limit("wasmi", &e.wasmi, &WasmFrontend::for_wasmi());
    });
}
