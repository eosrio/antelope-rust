//! Memory builtins of up to 4 KiB do not read the deadline clock; longer ones do.

use std::cell::Cell;

use antelope_primitives::{Checksum256, Name};
use antelope_wasm_engine::{
    ApplyInvocation, ExecutionOutcome, HostContext, HostFunctionRegistry, TrapKind, WasmEngine,
};
use antelope_wasm_frontend::{
    FEAT_ALL, ValidationMode, WasmConfig, WasmFrontend, whitelisted_intrinsics_for_mask,
};
use antelope_wasm_wasmtime::{WasmtimeEngine, WinchConfig};

/// `apply(op, _, len)`: makes one memory builtin call of `len` bytes.
const CONTRACT: &str = r#"(module
  (type $mem (func (param i32 i32 i32) (result i32)))
  (import "env" "memcpy" (func $memcpy (type $mem)))
  (import "env" "memmove" (func $memmove (type $mem)))
  (import "env" "memset" (func $memset (type $mem)))
  (import "env" "memcmp" (func $memcmp (type $mem)))
  (memory 1)
  (table 4 4 funcref)
  (elem (i32.const 0) $memcpy $memmove $memset $memcmp)
  (func (export "apply") (param $op i64) (param i64) (param $len i64)
    (drop (call_indirect (type $mem)
      (i32.const 32768) (i32.const 0) (i32.wrap_i64 (local.get $len))
      (i32.wrap_i64 (local.get $op))))))"#;

/// A host whose clock passes the deadline right after the engine's check on entry.
#[derive(Default)]
struct ExpiringHost {
    entered: Cell<bool>,
}

impl HostContext for ExpiringHost {
    fn receiver(&self) -> Name {
        Name(1)
    }

    fn host_registry(&self) -> Option<&HostFunctionRegistry> {
        None
    }

    fn check_deadline(&self) -> Result<(), TrapKind> {
        if self.entered.replace(true) {
            Err(TrapKind::DeadlineExceeded)
        } else {
            Ok(())
        }
    }

    fn call_host(
        &mut self,
        symbol: &str,
        _: &[u64],
        _: &mut [u8],
    ) -> Result<Option<u64>, TrapKind> {
        panic!("{symbol} is expected to run inline")
    }
}

#[test]
fn only_long_memory_builtins_read_the_deadline_clock() {
    let cfg = WasmConfig::default();
    std::thread::Builder::new()
        .stack_size(WinchConfig::required_os_thread_stack_bytes(&cfg).max(16 * 1024 * 1024))
        .spawn(move || {
            let module = WasmFrontend::for_native_compiled()
                .validate_and_rewrite(
                    Checksum256([7; 32]),
                    &wat::parse_str(CONTRACT).expect("valid wat"),
                    ValidationMode::Setcode,
                    &cfg,
                    &whitelisted_intrinsics_for_mask(FEAT_ALL),
                )
                .expect("rewrite");
            let engine = WasmtimeEngine::winch(&cfg).expect("winch");
            let prepared = engine.prepare(&module).expect("prepare");
            for op in 0..4 {
                for (len, expected) in [
                    (4096, ExecutionOutcome::Completed),
                    (4097, ExecutionOutcome::Trapped(TrapKind::DeadlineExceeded)),
                ] {
                    let invocation = ApplyInvocation {
                        receiver: Name(op),
                        code: Name(0),
                        action: Name(len),
                        max_pages: cfg.max_pages,
                        max_call_depth: cfg.max_call_depth,
                        deadline_us: 10_000_000,
                    };
                    let outcome = engine
                        .execute(&prepared, &invocation, &mut ExpiringHost::default())
                        .expect("execute");
                    assert_eq!(outcome, expected, "op={op} len={len}");
                }
            }
            assert_eq!(engine.stack_fallback_count(), 0);
        })
        .expect("spawn")
        .join()
        .expect("deadline checks");
}
