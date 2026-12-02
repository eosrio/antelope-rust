//! Probe 4 (`memory-shrink`): empirical test of Antelope's signed-negative
//! `memory.grow` shrinking semantics under Wasmtime Winch & Cranelift.
//!
//! Uses a custom `wasmtime::MemoryCreator` + `wasmtime::LinearMemory` backed by
//! OS virtual memory (`mmap`/`mprotect` on Linux/Unix, `VirtualAlloc`/`VirtualProtect`
//! on Windows) combined with rewriter-style host intrinsics:
//! - `env.__antelope_memory_grow(delta: i32) -> i32`
//! - `env.__antelope_memory_size() -> i32`
//!
//! Verifies all Antelope `negative_memory_grow` (`wasm_tests.cpp:2250`) invariants
//! empirically while `Strategy::Winch` + `signals_based_traps(true)` is active.

use std::sync::{Arc, Mutex};

use anyhow::Result;
use serde::Serialize;
use wasmtime::error::Context as _;
use wasmtime::{Caller, Config, Engine, Linker, Module, Store, Strategy, Trap};

const WASM_PAGE_SIZE: usize = 65_536;

/// Strictly isolated `unsafe` OS virtual-memory adapter implementing Wasmtime's
/// `unsafe trait LinearMemory` and `unsafe trait MemoryCreator`.
#[allow(unsafe_code)]
mod os_memory {
    use std::ptr::NonNull;
    use std::sync::{Arc, Mutex};

    use wasmtime::{LinearMemory, MemoryCreator, MemoryRequest, Result, bail, format_err};

    use super::WASM_PAGE_SIZE;

    /// Shared control block allowing the rewriter-emitted `env.__antelope_memory_grow`
    /// host function to shrink/re-grow page protections on the active linear memory.
    #[derive(Debug)]
    pub struct ShrinkControl {
        pub base_addr: usize,
        pub total_reserved_bytes: usize,
        pub logical_pages: u32,
        pub hwm_pages: u32,
        pub max_pages: u32,
        pub active: bool,
    }

    impl ShrinkControl {
        pub fn new(max_pages: u32) -> Self {
            Self {
                base_addr: 0,
                total_reserved_bytes: 0,
                logical_pages: 0,
                hwm_pages: 0,
                max_pages,
                active: false,
            }
        }

        /// Marks `[start_page, end_page)` as inaccessible (`PROT_NONE` / `PAGE_NOACCESS`).
        pub fn protect_none(&mut self, start_page: u32, end_page: u32) -> Result<()> {
            if !self.active || start_page >= end_page {
                return Ok(());
            }
            let offset = (start_page as usize) * WASM_PAGE_SIZE;
            let len = ((end_page - start_page) as usize) * WASM_PAGE_SIZE;
            if offset + len > self.total_reserved_bytes {
                bail!("protect_none range exceeds reservation");
            }
            let ptr = (self.base_addr + offset) as *mut u8;
            // SAFETY: `ptr..ptr+len` lies strictly inside the live OS virtual-memory
            // reservation owned by `ShrinkableLinearMemory` (`self.active == true`).
            unsafe { os_protect_none(ptr, len) }
        }

        /// Marks `[start_page, end_page)` as read-write AND zero-fills every byte.
        pub fn unprotect_and_zero(&mut self, start_page: u32, end_page: u32) -> Result<()> {
            if !self.active || start_page >= end_page {
                return Ok(());
            }
            let offset = (start_page as usize) * WASM_PAGE_SIZE;
            let len = ((end_page - start_page) as usize) * WASM_PAGE_SIZE;
            if offset + len > self.total_reserved_bytes {
                bail!("unprotect_and_zero range exceeds reservation");
            }
            let ptr = (self.base_addr + offset) as *mut u8;
            // SAFETY: `ptr..ptr+len` lies strictly inside the live OS virtual-memory
            // reservation owned by `ShrinkableLinearMemory`; we commit/unprotect to RW
            // and zero all bytes before returning control to guest WASM.
            unsafe {
                os_commit_rw(ptr, len)?;
                std::ptr::write_bytes(ptr, 0, len);
            }
            Ok(())
        }
    }

    pub struct ShrinkableMemoryCreator {
        pub control: Arc<Mutex<ShrinkControl>>,
    }

    struct ShrinkableLinearMemory {
        base: NonNull<u8>,
        total_mapped: usize,
        byte_size: usize,
        byte_capacity: usize,
        control: Arc<Mutex<ShrinkControl>>,
    }

    // SAFETY: `ShrinkableLinearMemory` exclusively owns its OS virtual-memory mapping
    // and only mutates page protections under `&mut self` or while guest execution is
    // paused inside the synchronous host call holding `&mut Store`.
    unsafe impl Send for ShrinkableLinearMemory {}
    // SAFETY: No unsynchronized interior mutation occurs across shared references.
    unsafe impl Sync for ShrinkableLinearMemory {}

    impl Drop for ShrinkableLinearMemory {
        fn drop(&mut self) {
            if let Ok(mut ctrl) = self.control.lock() {
                ctrl.active = false;
                ctrl.base_addr = 0;
            }
            // SAFETY: `self.base` was returned by `os_reserve` with length `self.total_mapped`
            // and is unmapped exactly once upon Drop.
            unsafe {
                os_release(self.base.as_ptr(), self.total_mapped);
            }
        }
    }

    // SAFETY: Upholds Wasmtime's `LinearMemory` contract:
    // - Base pointer never relocates up to `byte_capacity` (`reserved_size_in_bytes`).
    // - `guard_size_in_bytes` trailing bytes remain `PROT_NONE` / `PAGE_NOACCESS`.
    // - Newly committed pages are zero-filled before exposure to WASM.
    unsafe impl LinearMemory for ShrinkableLinearMemory {
        fn byte_size(&self) -> usize {
            self.byte_size
        }

        fn byte_capacity(&self) -> usize {
            self.byte_capacity
        }

        fn grow_to(&mut self, new_size: usize) -> Result<()> {
            if new_size > self.byte_capacity {
                bail!(
                    "requested grow_to({new_size}) exceeds byte_capacity({})",
                    self.byte_capacity
                );
            }
            if new_size > self.byte_size {
                let delta = new_size - self.byte_size;
                // SAFETY: `self.base + self.byte_size .. self.base + new_size` is inside
                // `self.byte_capacity <= self.total_mapped`.
                unsafe {
                    let ptr = self.base.as_ptr().add(self.byte_size);
                    os_commit_rw(ptr, delta)?;
                    std::ptr::write_bytes(ptr, 0, delta);
                }
                self.byte_size = new_size;
            }
            if let Ok(mut ctrl) = self.control.lock() {
                let new_pages = (self.byte_size / WASM_PAGE_SIZE) as u32;
                if new_pages > ctrl.hwm_pages {
                    ctrl.hwm_pages = new_pages;
                }
            }
            Ok(())
        }

        fn as_ptr(&self) -> *mut u8 {
            self.base.as_ptr()
        }
    }

    // SAFETY: Returns a zero-filled `ShrinkableLinearMemory` honoring `minimum`,
    // `reserved_size_in_bytes`, and trailing unmapped `guard_size_in_bytes`.
    unsafe impl MemoryCreator for ShrinkableMemoryCreator {
        fn new_memory(&self, request: &MemoryRequest<'_>) -> Result<Box<dyn LinearMemory>> {
            let minimum = request.minimum();
            let reserved = request.reserved_size_in_bytes().max(minimum);
            let guard = request.guard_size_in_bytes();
            let total_mapped = reserved
                .checked_add(guard)
                .ok_or_else(|| format_err!("virtual memory reservation overflow"))?
                .max(WASM_PAGE_SIZE);

            // SAFETY: Reserves `total_mapped` inaccessible virtual bytes (`PROT_NONE`/`PAGE_NOACCESS`).
            let base = unsafe { os_reserve(total_mapped)? };
            if minimum > 0 {
                // SAFETY: Commits `[0..minimum)` within `total_mapped` as zeroed read-write.
                unsafe {
                    if let Err(err) = os_commit_rw(base.as_ptr(), minimum) {
                        os_release(base.as_ptr(), total_mapped);
                        return Err(err);
                    }
                    std::ptr::write_bytes(base.as_ptr(), 0, minimum);
                }
            }

            let init_pages = (minimum / WASM_PAGE_SIZE) as u32;
            let req_max_pages = request
                .maximum()
                .map_or(u32::MAX, |b| (b / WASM_PAGE_SIZE) as u32);

            if let Ok(mut ctrl) = self.control.lock() {
                ctrl.base_addr = base.as_ptr() as usize;
                ctrl.total_reserved_bytes = reserved;
                ctrl.logical_pages = init_pages;
                ctrl.hwm_pages = init_pages;
                ctrl.max_pages = ctrl.max_pages.min(req_max_pages);
                ctrl.active = true;
            }

            Ok(Box::new(ShrinkableLinearMemory {
                base,
                total_mapped,
                byte_size: minimum,
                byte_capacity: reserved,
                control: Arc::clone(&self.control),
            }))
        }
    }

    #[cfg(unix)]
    unsafe fn os_reserve(len: usize) -> Result<NonNull<u8>> {
        // SAFETY: Anonymous private mapping of `len` bytes with `PROT_NONE`.
        let ptr = unsafe {
            libc::mmap(
                std::ptr::null_mut(),
                len,
                libc::PROT_NONE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if ptr == libc::MAP_FAILED {
            bail!(
                "mmap(PROT_NONE, {len}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        NonNull::new(ptr.cast::<u8>()).ok_or_else(|| format_err!("mmap returned null"))
    }

    #[cfg(unix)]
    unsafe fn os_commit_rw(ptr: *mut u8, len: usize) -> Result<()> {
        // SAFETY: Caller guarantees `[ptr, ptr+len)` lies within our live mmap region.
        let rc = unsafe { libc::mprotect(ptr.cast(), len, libc::PROT_READ | libc::PROT_WRITE) };
        if rc != 0 {
            bail!(
                "mprotect(PROT_READ|PROT_WRITE, {len}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    unsafe fn os_protect_none(ptr: *mut u8, len: usize) -> Result<()> {
        // SAFETY: Caller guarantees `[ptr, ptr+len)` lies within our live mmap region.
        let rc = unsafe { libc::mprotect(ptr.cast(), len, libc::PROT_NONE) };
        if rc != 0 {
            bail!(
                "mprotect(PROT_NONE, {len}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    #[cfg(unix)]
    unsafe fn os_release(ptr: *mut u8, len: usize) {
        // SAFETY: Matches original `mmap` base pointer and length.
        unsafe {
            let _ = libc::munmap(ptr.cast(), len);
        }
    }

    #[cfg(windows)]
    unsafe fn os_reserve(len: usize) -> Result<NonNull<u8>> {
        use windows_sys::Win32::System::Memory::{MEM_RESERVE, PAGE_NOACCESS, VirtualAlloc};
        // SAFETY: Reserves `len` bytes of virtual address space with `PAGE_NOACCESS`.
        let ptr = unsafe { VirtualAlloc(std::ptr::null(), len, MEM_RESERVE, PAGE_NOACCESS) };
        NonNull::new(ptr.cast::<u8>()).ok_or_else(|| {
            format_err!(
                "VirtualAlloc(MEM_RESERVE, {len}) failed: {}",
                std::io::Error::last_os_error()
            )
        })
    }

    #[cfg(windows)]
    unsafe fn os_commit_rw(ptr: *mut u8, len: usize) -> Result<()> {
        use windows_sys::Win32::System::Memory::{
            MEM_COMMIT, PAGE_READWRITE, VirtualAlloc, VirtualProtect,
        };
        // SAFETY: Committing an already-committed range is a valid idempotent call in Win32;
        // following with `VirtualProtect(PAGE_READWRITE)` restores access if previously protected
        // with `PAGE_NOACCESS`.
        let committed = unsafe { VirtualAlloc(ptr.cast(), len, MEM_COMMIT, PAGE_READWRITE) };
        if committed.is_null() {
            bail!(
                "VirtualAlloc(MEM_COMMIT, {len}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        let mut old = 0u32;
        let ok = unsafe { VirtualProtect(ptr.cast(), len, PAGE_READWRITE, &mut old) };
        if ok == 0 {
            bail!(
                "VirtualProtect(PAGE_READWRITE, {len}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    unsafe fn os_protect_none(ptr: *mut u8, len: usize) -> Result<()> {
        use windows_sys::Win32::System::Memory::{PAGE_NOACCESS, VirtualProtect};
        let mut old = 0u32;
        // SAFETY: Caller guarantees `[ptr, ptr+len)` is committed inside our reservation.
        let ok = unsafe { VirtualProtect(ptr.cast(), len, PAGE_NOACCESS, &mut old) };
        if ok == 0 {
            bail!(
                "VirtualProtect(PAGE_NOACCESS, {len}) failed: {}",
                std::io::Error::last_os_error()
            );
        }
        Ok(())
    }

    #[cfg(windows)]
    unsafe fn os_release(ptr: *mut u8, _len: usize) {
        use windows_sys::Win32::System::Memory::{MEM_RELEASE, VirtualFree};
        // SAFETY: Matches original `VirtualAlloc(MEM_RESERVE)` base pointer (`dwSize = 0` for `MEM_RELEASE`).
        unsafe {
            let _ = VirtualFree(ptr.cast(), 0, MEM_RELEASE);
        }
    }
}

/// Guest contract exercising rewritten `memory.grow` / `memory.size`, loads/stores to
/// shrunk pages, re-growth zero-fill, and raw stock `memory.grow(-1)` control comparison.
const SHRINK_TEST_WAT: &str = r#"
(module
  (import "env" "__antelope_memory_grow" (func $agrow (param i32) (result i32)))
  (import "env" "__antelope_memory_size" (func $asize (result i32)))
  (memory (export "memory") 1 16)

  (func (export "grow") (param $delta i32) (result i32)
    (call $agrow (local.get $delta))
  )
  (func (export "logical_size") (result i32)
    (call $asize)
  )
  (func (export "raw_wasm_size") (result i32)
    (memory.size)
  )
  (func (export "raw_wasm_grow") (param $delta i32) (result i32)
    (memory.grow (local.get $delta))
  )
  (func (export "store_i32") (param $addr i32) (param $val i32)
    (i32.store (local.get $addr) (local.get $val))
  )
  (func (export "load_i32") (param $addr i32) (result i32)
    (i32.load (local.get $addr))
  )
)
"#;

#[derive(Debug, Clone, Serialize)]
pub struct MemoryShrinkEngineResult {
    pub engine: &'static str,
    pub os_protection_api: &'static str,
    pub stock_negative_grow_returns_minus_one: bool,
    pub grow_to_4_pages_ok: bool,
    pub shrink_by_2_returned_old_pages: i32,
    pub logical_size_after_shrink: i32,
    pub raw_wasm_size_after_shrink_hwm: i32,
    pub page0_preserved_after_shrink: bool,
    pub load_shrunk_page_trapped_oob: bool,
    pub load_shrunk_page_trap_name: Option<String>,
    pub store_shrunk_page_trapped_oob: bool,
    pub store_shrunk_page_trap_name: Option<String>,
    pub regrow_returned_old_pages: i32,
    pub regrown_page_zero_filled: bool,
    pub underflow_shrink_rejected: bool,
    pub all_checks_passed: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct MemoryShrinkProbeReport {
    pub results: Vec<MemoryShrinkEngineResult>,
    pub hwm_desync_observed: bool,
    pub passed: bool,
}

fn run_for_strategy(
    strategy: Strategy,
    engine_name: &'static str,
) -> Result<MemoryShrinkEngineResult> {
    let control = Arc::new(Mutex::new(os_memory::ShrinkControl::new(16)));
    let creator = Arc::new(os_memory::ShrinkableMemoryCreator {
        control: Arc::clone(&control),
    });

    let mut cfg = Config::new();
    cfg.strategy(strategy)
        .signals_based_traps(true)
        .table_lazy_init(true)
        .with_host_memory(creator);

    let engine = Engine::new(&cfg).context("failed to build memory-shrink engine")?;
    let module = Module::new(&engine, SHRINK_TEST_WAT)?;

    let mut linker = Linker::new(&engine);
    let ctrl_grow = Arc::clone(&control);
    linker.func_wrap(
        "env",
        "__antelope_memory_grow",
        move |mut caller: Caller<'_, ()>, delta: i32| -> i32 {
            let Some(wasmtime::Extern::Memory(mem)) = caller.get_export("memory") else {
                return -1;
            };
            let (old_pages, hwm_pages, max_pages) = {
                let Ok(ctrl) = ctrl_grow.lock() else {
                    return -1;
                };
                (ctrl.logical_pages, ctrl.hwm_pages, ctrl.max_pages)
            };

            let new_pages_i64 = i64::from(old_pages) + i64::from(delta);
            if new_pages_i64 < 0 || new_pages_i64 > i64::from(max_pages) {
                return -1;
            }
            let new_pages = new_pages_i64 as u32;

            if new_pages < old_pages {
                // Shrink: mark released pages inaccessible via mprotect/VirtualProtect.
                let Ok(mut ctrl) = ctrl_grow.lock() else {
                    return -1;
                };
                if ctrl.protect_none(new_pages, old_pages).is_err() {
                    return -1;
                }
                ctrl.logical_pages = new_pages;
                return old_pages as i32;
            }

            if new_pages > old_pages {
                // Step 1: re-enable & zero any previously shrunk pages up to hwm_pages.
                let reuse_end = new_pages.min(hwm_pages);
                if reuse_end > old_pages {
                    let Ok(mut ctrl) = ctrl_grow.lock() else {
                        return -1;
                    };
                    if ctrl.unprotect_and_zero(old_pages, reuse_end).is_err() {
                        return -1;
                    }
                }
                // Step 2: grow Wasmtime's high-water mark if exceeding previous hwm_pages.
                if new_pages > hwm_pages {
                    let extra = u64::from(new_pages - hwm_pages);
                    if mem.grow(&mut caller, extra).is_err() {
                        return -1;
                    }
                }
                if let Ok(mut ctrl) = ctrl_grow.lock() {
                    ctrl.logical_pages = new_pages;
                }
            }

            old_pages as i32
        },
    )?;

    let ctrl_size = Arc::clone(&control);
    linker.func_wrap("env", "__antelope_memory_size", move || -> i32 {
        ctrl_size
            .lock()
            .map(|c| c.logical_pages as i32)
            .unwrap_or(0)
    })?;

    let mut store = Store::new(&engine, ());
    let instance = linker.instantiate(&mut store, &module)?;

    let grow = instance.get_typed_func::<i32, i32>(&mut store, "grow")?;
    let logical_size = instance.get_typed_func::<(), i32>(&mut store, "logical_size")?;
    let raw_wasm_size = instance.get_typed_func::<(), i32>(&mut store, "raw_wasm_size")?;
    let raw_wasm_grow = instance.get_typed_func::<i32, i32>(&mut store, "raw_wasm_grow")?;
    let store_i32 = instance.get_typed_func::<(i32, i32), ()>(&mut store, "store_i32")?;
    let load_i32 = instance.get_typed_func::<i32, i32>(&mut store, "load_i32")?;

    // Control check: stock WASM `memory.grow(-1)` fails (-1) instead of shrinking.
    let stock_negative_grow_returns_minus_one = raw_wasm_grow.call(&mut store, -1)? == -1;

    // Step 1: write sentinel to page 0, grow +3 (1 -> 4 pages), write sentinel to page 3.
    let sentinel_p0 = 0x1234_5678_i32;
    let sentinel_p3 = 0x5AFE_BABE_u32 as i32;
    let page3_addr = (3 * WASM_PAGE_SIZE) as i32;
    let page2_addr = (2 * WASM_PAGE_SIZE) as i32;

    store_i32.call(&mut store, (0, sentinel_p0))?;
    let old_before_grow = grow.call(&mut store, 3)?;
    store_i32.call(&mut store, (page3_addr, sentinel_p3))?;
    let read_p3_before = load_i32.call(&mut store, page3_addr)?;
    let grow_to_4_pages_ok = old_before_grow == 1
        && logical_size.call(&mut store, ())? == 4
        && read_p3_before == sentinel_p3;

    // Step 2: shrink by -2 (4 -> 2 pages).
    let shrink_by_2_returned_old_pages = grow.call(&mut store, -2)?;
    let logical_size_after_shrink = logical_size.call(&mut store, ())?;
    let raw_wasm_size_after_shrink_hwm = raw_wasm_size.call(&mut store, ())?;
    let page0_preserved_after_shrink = load_i32.call(&mut store, 0)? == sentinel_p0;

    // Step 3: load from shrunk page 3 MUST trap with MemoryOutOfBounds via signal handler!
    let load_res = load_i32.call(&mut store, page3_addr);
    let (load_shrunk_page_trapped_oob, load_shrunk_page_trap_name) = match load_res {
        Err(err) => {
            let trap = err.downcast_ref::<Trap>().copied();
            (
                trap == Some(Trap::MemoryOutOfBounds),
                Some(trap.map_or_else(|| err.to_string(), |t| format!("{t:?}"))),
            )
        }
        Ok(v) => (false, Some(format!("unexpected_ok({v})"))),
    };

    // Step 4: store to shrunk page 2 MUST trap with MemoryOutOfBounds via signal handler!
    let store_res = store_i32.call(&mut store, (page2_addr, 42));
    let (store_shrunk_page_trapped_oob, store_shrunk_page_trap_name) = match store_res {
        Err(err) => {
            let trap = err.downcast_ref::<Trap>().copied();
            (
                trap == Some(Trap::MemoryOutOfBounds),
                Some(trap.map_or_else(|| err.to_string(), |t| format!("{t:?}"))),
            )
        }
        Ok(()) => (false, Some("unexpected_ok".to_owned())),
    };

    // Step 5: re-grow by +2 (2 -> 4 pages) and confirm page 3 is zero-filled!
    let regrow_returned_old_pages = grow.call(&mut store, 2)?;
    let regrown_val = load_i32.call(&mut store, page3_addr)?;
    let regrown_page_zero_filled = regrown_val == 0 && logical_size.call(&mut store, ())? == 4;

    // Step 6: shrinking below 0 pages MUST fail (-1) without changing size.
    let underflow_ret = grow.call(&mut store, -10)?;
    let underflow_shrink_rejected = underflow_ret == -1 && logical_size.call(&mut store, ())? == 4;

    let all_checks_passed = stock_negative_grow_returns_minus_one
        && grow_to_4_pages_ok
        && shrink_by_2_returned_old_pages == 4
        && logical_size_after_shrink == 2
        && page0_preserved_after_shrink
        && load_shrunk_page_trapped_oob
        && store_shrunk_page_trapped_oob
        && regrow_returned_old_pages == 2
        && regrown_page_zero_filled
        && underflow_shrink_rejected;

    Ok(MemoryShrinkEngineResult {
        engine: engine_name,
        os_protection_api: if cfg!(windows) {
            "VirtualAlloc/VirtualProtect(PAGE_NOACCESS)"
        } else {
            "mmap/mprotect(PROT_NONE)"
        },
        stock_negative_grow_returns_minus_one,
        grow_to_4_pages_ok,
        shrink_by_2_returned_old_pages,
        logical_size_after_shrink,
        raw_wasm_size_after_shrink_hwm,
        page0_preserved_after_shrink,
        load_shrunk_page_trapped_oob,
        load_shrunk_page_trap_name,
        store_shrunk_page_trapped_oob,
        store_shrunk_page_trap_name,
        regrow_returned_old_pages,
        regrown_page_zero_filled,
        underflow_shrink_rejected,
        all_checks_passed,
    })
}

/// Runs the Spike 2 `memory-shrink` feasibility probe under both Winch and Cranelift.
pub fn run_memory_shrink_probe() -> Result<MemoryShrinkProbeReport> {
    let winch = run_for_strategy(Strategy::Winch, "winch")?;
    let cranelift = run_for_strategy(Strategy::Cranelift, "cranelift")?;

    let hwm_desync_observed =
        winch.raw_wasm_size_after_shrink_hwm != winch.logical_size_after_shrink;
    let passed = winch.all_checks_passed && cranelift.all_checks_passed;

    Ok(MemoryShrinkProbeReport {
        results: vec![winch, cranelift],
        hwm_desync_observed,
        passed,
    })
}
