//! The in-module path for short `memcpy`/`memmove`/`memset` must be indistinguishable from the
//! host import. A direct call takes the fast path; the same call through the table does not.

use antelope_host::{HostRuntime, InMemoryHostBackend};
use antelope_primitives::{Checksum256, Name};
use antelope_wasm_engine::{ApplyInvocation, ExecutionOutcome, WasmEngine};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmi::{WasmiEngine, WasmiEngineConfig};
use antelope_wasm_wasmtime::{WasmtimeEngine, WasmtimeEngineConfig, WinchConfig};

const REGION: u32 = 192;
const PAGE: u32 = 65_536;
const START_PAGES: i32 = 2;

/// `apply(op | indirect << 8 | region << 32, dst | src << 32, len)`: grows memory by `grow` pages
/// (`None`: no `memory.grow` in the module), fills `region`, makes one call, returns `region`.
fn contract(grow: Option<i32>) -> Vec<u8> {
    let grow = grow.map_or(String::new(), |pages| {
        format!("(drop (memory.grow (i32.const {pages})))")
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

fn check<E: WasmEngine>(name: &str, engine: &E, frontend: &WasmFrontend, grow: Option<i32>) {
    let cfg = WasmConfig::default();
    let allowed = whitelisted_intrinsics_for_mask(FEAT_ALL);
    let module = frontend
        .validate_and_rewrite(
            Checksum256([7; 32]),
            &contract(grow),
            ValidationMode::Setcode,
            &cfg,
            &allowed,
        )
        .expect("rewrite");
    let prepared = engine.prepare(&module).expect("prepare");
    let run = |op: u64, indirect: u64, region: u32, dst: u32, src: u32, len: u32| {
        let receiver = Name(op | (indirect << 8) | (u64::from(region) << 32));
        let mut host = HostRuntime::new(InMemoryHostBackend::new(receiver));
        let invocation = ApplyInvocation {
            receiver,
            code: Name(u64::from(dst) | (u64::from(src) << 32)),
            action: Name(u64::from(len)),
            max_pages: cfg.max_pages,
            max_call_depth: cfg.max_call_depth,
            deadline_us: 10_000_000,
        };
        let outcome = engine
            .execute(&prepared, &invocation, &mut host)
            .expect("execute");
        (outcome, host.backend().return_value.clone())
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

#[test]
fn short_memory_calls_match_the_host_import() {
    let cfg = WasmConfig::default();
    std::thread::Builder::new()
        .stack_size(WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024))
        .spawn(move || {
            let winch = WasmtimeEngine::winch(&cfg).expect("winch");
            let cranelift = WasmtimeEngine::new(WasmtimeEngineConfig::cranelift_for(&cfg), &cfg)
                .expect("cranelift")
                .with_compiler_bin(env!("CARGO_BIN_EXE_antelope-cranelift-compiler"));
            let wasmi_cfg = WasmiEngineConfig {
                max_stack_frames: cfg.max_call_depth + WasmiEngineConfig::SOFTFLOAT_FRAME_HEADROOM,
                ..WasmiEngineConfig::default()
            };
            let wasmi = WasmiEngine::new(wasmi_cfg, &cfg).expect("wasmi");

            // What nodes run: no software bounds. A shrinking contract is retried with them.
            let native = WasmFrontend::for_native_compiled();
            for grow in [None, Some(0), Some(1)] {
                check("winch", &winch, &native, grow);
                check("cranelift", &cranelift, &native, grow);
            }
            let software = WasmFrontend::for_in_module_softfloat();
            for grow in [Some(0), Some(1), Some(-1)] {
                check("winch, software bounds", &winch, &software, grow);
                check("cranelift, software bounds", &cranelift, &software, grow);
                check("wasmi", &wasmi, &WasmFrontend::for_wasmi(), grow);
            }
        })
        .expect("spawn")
        .join()
        .expect("fast path matches the import");
}
