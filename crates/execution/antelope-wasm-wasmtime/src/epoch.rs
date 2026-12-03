//! Per-engine isolated wall-clock epoch interruption driver.
//!
//! Each [`WasmtimeEngine`] owns an independent [`EpochDriver`] so a deadline timeout
//! in one engine/thread never perturbs unrelated threads. Within an engine, Wasmtime
//! evaluates `store.set_epoch_deadline(delta)` per-store against the engine's monotonic
//! epoch counter, providing double isolation.
//!
//! Design properties:
//! - **0% idle CPU:** parks on a `Condvar` whenever zero invocations are active.
//! - **Low hot-path overhead:** normal short actions with generous deadlines (e.g., 30 s)
//!   keep the ticker asleep on `Condvar::wait_timeout` rather than spinning.
//! - **Sub-ms precision near short deadlines:** switches to `Instant`-paced 1 ms stepping
//!   (Spike 2 pattern) whenever an active invocation has `<= 25 ms` remaining, bypassing
//!   Windows' default 15.6 ms timer quantum.
//! - **Clean shutdown:** joins its single background thread on `Drop` (zero leaked threads).

use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use wasmtime::Engine;

/// Duration of one Wasmtime epoch tick in microseconds (`1 ms`).
pub const EPOCH_TICK_US: u64 = 1_000;

/// Threshold below which the ticker uses `Instant`-paced high-precision stepping so
/// short deadlines (e.g. 5–20 ms) interrupt promptly even on Windows' 15.6 ms clock.
const HIGH_PRECISION_WINDOW: Duration = Duration::from_millis(25);

#[derive(Default)]
struct DriverState {
    active_count: usize,
    /// Earliest wall-clock deadline across currently active invocations on this engine.
    /// Recomputed lazily from `deadlines` whenever an invocation exits.
    deadlines: Vec<Instant>,
    shutdown: bool,
}

impl DriverState {
    fn earliest_deadline(&self) -> Option<Instant> {
        self.deadlines.iter().copied().min()
    }
}

/// Isolated background epoch ticker bound to one logical `WasmtimeEngine` (driving its
/// Winch engine and optional Cranelift engine in lockstep).
pub(crate) struct EpochDriver {
    state: Arc<(Mutex<DriverState>, Condvar)>,
    handle: Mutex<Option<JoinHandle<()>>>,
}

impl std::fmt::Debug for EpochDriver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let active = self.state.0.lock().map_or(0, |guard| guard.active_count);
        f.debug_struct("EpochDriver")
            .field("active_invocations", &active)
            .finish()
    }
}

impl EpochDriver {
    /// Spawns a single idle-parked epoch ticker thread driving `engines`.
    pub(crate) fn new(engines: Vec<Engine>) -> Self {
        let state = Arc::new((Mutex::new(DriverState::default()), Condvar::new()));
        let bg_state = Arc::clone(&state);

        let handle = thread::Builder::new()
            .name("antelope-wasmtime-epoch".to_owned())
            .spawn(move || ticker_loop(engines, bg_state))
            .expect("failed to spawn antelope-wasmtime epoch ticker thread");

        Self {
            state,
            handle: Mutex::new(Some(handle)),
        }
    }

    /// Registers an active invocation deadline and returns an RAII [`EpochGuard`] plus
    /// the exact tick budget to pass to `store.set_epoch_deadline(ticks)`.
    pub(crate) fn arm(&self, deadline_us: u64) -> (EpochGuard<'_>, u64) {
        let ticks = deadline_us.div_ceil(EPOCH_TICK_US).max(1);
        let wall_deadline = Instant::now() + Duration::from_micros(deadline_us);

        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            let was_idle = guard.active_count == 0;
            let prev_earliest = guard.earliest_deadline();
            guard.active_count += 1;
            guard.deadlines.push(wall_deadline);
            let needs_wake = was_idle || prev_earliest.is_none_or(|prev| wall_deadline < prev);
            if needs_wake {
                cvar.notify_one();
            }
        }

        (
            EpochGuard {
                driver: self,
                wall_deadline,
            },
            ticks,
        )
    }
}

impl Drop for EpochDriver {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.state;
        if let Ok(mut guard) = lock.lock() {
            guard.shutdown = true;
            cvar.notify_all();
        }
        if let Ok(mut handle_slot) = self.handle.lock()
            && let Some(handle) = handle_slot.take()
        {
            let _ = handle.join();
        }
    }
}

/// RAII guard unregistering an invocation from [`EpochDriver`] on normal return, trap, or panic.
pub(crate) struct EpochGuard<'a> {
    driver: &'a EpochDriver,
    wall_deadline: Instant,
}

impl Drop for EpochGuard<'_> {
    fn drop(&mut self) {
        let (lock, _) = &*self.driver.state;
        if let Ok(mut guard) = lock.lock() {
            guard.active_count = guard.active_count.saturating_sub(1);
            if let Some(pos) = guard
                .deadlines
                .iter()
                .position(|&d| d == self.wall_deadline)
            {
                guard.deadlines.swap_remove(pos);
            }
        }
    }
}

fn ticker_loop(engines: Vec<Engine>, state: Arc<(Mutex<DriverState>, Condvar)>) {
    let tick = Duration::from_micros(EPOCH_TICK_US);
    let (lock, cvar) = &*state;

    loop {
        let earliest = {
            let mut guard = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            while !guard.shutdown && guard.active_count == 0 {
                guard = match cvar.wait(guard) {
                    Ok(g) => g,
                    Err(poisoned) => poisoned.into_inner(),
                };
            }
            if guard.shutdown {
                return;
            }
            guard.earliest_deadline()
        };

        let mut last_tick = Instant::now();
        let mut next_tick = last_tick + tick;

        loop {
            let now = Instant::now();
            if now >= next_tick {
                // Advance engine epochs proportionally to elapsed 1 ms intervals so that
                // even coarse OS sleeps keep store epoch deadlines aligned with wall time.
                let elapsed_us = now.saturating_duration_since(last_tick).as_micros() as u64;
                let steps = (elapsed_us / EPOCH_TICK_US).max(1);
                for _ in 0..steps {
                    for engine in &engines {
                        engine.increment_epoch();
                    }
                }
                last_tick += Duration::from_micros(steps.saturating_mul(EPOCH_TICK_US));
                next_tick = last_tick + tick;
                if next_tick <= now {
                    last_tick = now;
                    next_tick = now + tick;
                }
            }

            // Re-check active set and earliest remaining deadline.
            let guard = match lock.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            if guard.shutdown {
                return;
            }
            if guard.active_count == 0 {
                break;
            }
            let current_earliest = guard.earliest_deadline().or(earliest);
            let remaining_to_deadline = current_earliest
                .map(|d| d.saturating_duration_since(Instant::now()))
                .unwrap_or(Duration::from_secs(60));

            if remaining_to_deadline > HIGH_PRECISION_WINDOW {
                // Generous deadline: sleep cleanly on Condvar (wakes immediately if a short-
                // deadline invocation arrives or engine shuts down).
                let wait_dur =
                    tick.min(remaining_to_deadline.saturating_sub(HIGH_PRECISION_WINDOW));
                let _ = cvar.wait_timeout(guard, wait_dur.max(Duration::from_millis(1)));
            } else {
                // Near a deadline: drop mutex and pace precisely against `Instant`.
                drop(guard);
                let until_tick = next_tick.saturating_duration_since(Instant::now());
                if until_tick > Duration::from_millis(2) {
                    thread::sleep(Duration::from_millis(1));
                } else if !until_tick.is_zero() {
                    thread::yield_now();
                }
            }
        }
    }
}
