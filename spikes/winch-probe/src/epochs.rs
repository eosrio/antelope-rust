//! Probe 1 (`epochs`): empirical test of Wasmtime Winch epoch interruption.
//!
//! Settles the contradiction between Wasmtime's rustdoc (which claims epochs are
//! incompatible with Winch) and Wasmtime 51.0.0's Winch codegen (which emits
//! epoch checks at loop headers and function prologues).

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::Result;
use serde::Serialize;
use wasmtime::error::Context as _;
use wasmtime::{Config, Engine, Instance, Module, Store, Strategy, Trap};

/// Tight infinite loop testing Winch's loop-header epoch check (`visitor.rs::visit_loop`).
const TIGHT_LOOP_WAT: &str = r#"
(module
  (func (export "spin")
    (loop $l
      br $l
    )
  )
)
"#;

/// Deeply mutually-recursive binary-branching workload with ZERO loop opcodes.
///
/// At depth 30, peak call depth is only 31 frames (never hits stack overflow),
/// while total function entries reach ~2^31 (~2.1B calls). Interruption proves
/// Winch emits epoch checks on function prologues (`maybe_emit_epoch_check`).
const MUTUAL_RECURSION_WAT: &str = r#"
(module
  (func $a (export "recurse") (param $d i32) (result i32)
    (if (result i32) (i32.le_s (local.get $d) (i32.const 0))
      (then (i32.const 1))
      (else
        (i32.add
          (call $b (i32.sub (local.get $d) (i32.const 1)))
          (call $b (i32.sub (local.get $d) (i32.const 1)))
        )
      )
    )
  )
  (func $b (param $d i32) (result i32)
    (if (result i32) (i32.le_s (local.get $d) (i32.const 0))
      (then (i32.const 1))
      (else
        (i32.add
          (call $a (i32.sub (local.get $d) (i32.const 1)))
          (call $a (i32.sub (local.get $d) (i32.const 1)))
        )
      )
    )
  )
)
"#;

/// Finite compute workload for concurrent healthy-vs-overdue isolation testing.
const HEALTHY_COMPUTE_WAT: &str = r#"
(module
  (func (export "work") (param $iters i32) (result i64)
    (local $i i32)
    (local $acc i64)
    (local.set $acc (i64.const 1))
    (loop $l
      (local.set $acc
        (i64.xor
          (i64.mul (local.get $acc) (i64.const 6364136223846793005))
          (i64.extend_i32_u (local.get $i))
        )
      )
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $l (i32.lt_u (local.get $i) (local.get $iters)))
    )
    (local.get $acc)
  )
)
"#;

#[derive(Debug, Clone, Serialize)]
pub struct LatencySummaryUs {
    pub min_us: u64,
    pub p50_us: u64,
    pub p95_us: u64,
    pub p99_us: u64,
    pub max_us: u64,
    pub mean_us: f64,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpochScenarioResult {
    pub workload: &'static str,
    pub deadline_ms: u64,
    pub trials: usize,
    pub interrupted_ok: usize,
    pub unexpected_traps: usize,
    pub wall_elapsed: LatencySummaryUs,
    pub overshoot_beyond_deadline: LatencySummaryUs,
}

#[derive(Debug, Clone, Serialize)]
pub struct ConcurrentIsolationResult {
    pub mode: &'static str,
    pub pairs: usize,
    pub overdue_interrupted_ok: usize,
    pub healthy_completed_ok: usize,
    pub healthy_false_kills: usize,
    pub checksum_consistent: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct EpochProbeReport {
    pub winch_epoch_config_accepted: bool,
    pub ticker_interval_ms: u64,
    pub measured_ticker_mean_us: f64,
    pub scenarios: Vec<EpochScenarioResult>,
    pub concurrent_shared_engine: ConcurrentIsolationResult,
    pub concurrent_isolated_engines: ConcurrentIsolationResult,
    pub passed: bool,
}

fn build_winch_epoch_engine() -> Result<Engine> {
    let mut cfg = Config::new();
    cfg.strategy(Strategy::Winch)
        .epoch_interruption(true)
        .signals_based_traps(true)
        .table_lazy_init(true);
    Ok(Engine::new(&cfg)
        .context("failed to construct Wasmtime Winch engine with epoch_interruption")?)
}

/// High-precision 1ms epoch ticker thread using `Instant` pacing so Windows' default
/// 15.6ms sleep timer quantum does not distort measured Winch interruption latency.
struct EpochTicker {
    stop: Arc<AtomicBool>,
    ticks: Arc<AtomicU64>,
    start: Instant,
    handle: Option<thread::JoinHandle<()>>,
}

impl EpochTicker {
    fn start(engines: Vec<Engine>, interval: Duration) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let ticks = Arc::new(AtomicU64::new(0));
        let stop_bg = Arc::clone(&stop);
        let ticks_bg = Arc::clone(&ticks);
        let start = Instant::now();

        let handle = thread::Builder::new()
            .name("winch-epoch-ticker".to_owned())
            .spawn(move || {
                let mut next_tick = start + interval;
                while !stop_bg.load(Ordering::Relaxed) {
                    let now = Instant::now();
                    if now >= next_tick {
                        for engine in &engines {
                            engine.increment_epoch();
                        }
                        ticks_bg.fetch_add(1, Ordering::Relaxed);
                        next_tick += interval;
                        // Catch up if scheduler preempted the ticker by multiple intervals.
                        if next_tick < now {
                            next_tick = now + interval;
                        }
                    } else {
                        let remaining = next_tick.saturating_duration_since(now);
                        if remaining > Duration::from_millis(2) {
                            thread::sleep(Duration::from_millis(1));
                        } else {
                            thread::yield_now();
                        }
                    }
                }
            })
            .expect("spawn epoch ticker thread");

        Self {
            stop,
            ticks,
            start,
            handle: Some(handle),
        }
    }

    fn measured_tick_mean_us(&self) -> f64 {
        let count = self.ticks.load(Ordering::Relaxed);
        if count == 0 {
            return 0.0;
        }
        self.start.elapsed().as_micros() as f64 / count as f64
    }
}

impl Drop for EpochTicker {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let _ = handle.join();
        }
    }
}

fn summarize_us(mut samples: Vec<u64>) -> LatencySummaryUs {
    if samples.is_empty() {
        return LatencySummaryUs {
            min_us: 0,
            p50_us: 0,
            p95_us: 0,
            p99_us: 0,
            max_us: 0,
            mean_us: 0.0,
        };
    }
    samples.sort_unstable();
    let len = samples.len();
    let pct = |p: usize| -> u64 {
        let idx = ((len - 1) * p) / 100;
        samples[idx]
    };
    let sum: u128 = samples.iter().map(|&v| u128::from(v)).sum();
    LatencySummaryUs {
        min_us: samples[0],
        p50_us: pct(50),
        p95_us: pct(95),
        p99_us: pct(99),
        max_us: samples[len - 1],
        mean_us: sum as f64 / len as f64,
    }
}

fn run_loop_trials(
    engine: &Engine,
    module: &Module,
    deadline_ms: u64,
    trials: usize,
) -> Result<EpochScenarioResult> {
    let mut interrupted_ok = 0usize;
    let mut unexpected_traps = 0usize;
    let mut wall_samples = Vec::with_capacity(trials);
    let mut overshoot_samples = Vec::with_capacity(trials);
    let deadline_us = deadline_ms * 1_000;

    for _ in 0..trials {
        let mut store = Store::new(engine, ());
        store.set_epoch_deadline(deadline_ms);
        let instance = Instance::new(&mut store, module, &[])?;
        let spin = instance.get_typed_func::<(), ()>(&mut store, "spin")?;

        let started = Instant::now();
        let outcome = spin.call(&mut store, ());
        let elapsed_us = started.elapsed().as_micros() as u64;

        match outcome {
            Err(err) if err.downcast_ref::<Trap>() == Some(&Trap::Interrupt) => {
                interrupted_ok += 1;
            }
            _ => {
                unexpected_traps += 1;
            }
        }
        wall_samples.push(elapsed_us);
        overshoot_samples.push(elapsed_us.saturating_sub(deadline_us));
    }

    Ok(EpochScenarioResult {
        workload: "tight_infinite_loop",
        deadline_ms,
        trials,
        interrupted_ok,
        unexpected_traps,
        wall_elapsed: summarize_us(wall_samples),
        overshoot_beyond_deadline: summarize_us(overshoot_samples),
    })
}

fn run_mutual_recursion_trials(
    engine: &Engine,
    module: &Module,
    deadline_ms: u64,
    trials: usize,
) -> Result<EpochScenarioResult> {
    let mut interrupted_ok = 0usize;
    let mut unexpected_traps = 0usize;
    let mut wall_samples = Vec::with_capacity(trials);
    let mut overshoot_samples = Vec::with_capacity(trials);
    let deadline_us = deadline_ms * 1_000;

    for _ in 0..trials {
        let mut store = Store::new(engine, ());
        store.set_epoch_deadline(deadline_ms);
        let instance = Instance::new(&mut store, module, &[])?;
        let recurse = instance.get_typed_func::<i32, i32>(&mut store, "recurse")?;

        let started = Instant::now();
        // Depth 30 => ~2^31 function prologues, zero loops, max 31 frames deep.
        let outcome = recurse.call(&mut store, 30);
        let elapsed_us = started.elapsed().as_micros() as u64;

        match outcome {
            Err(err) if err.downcast_ref::<Trap>() == Some(&Trap::Interrupt) => {
                interrupted_ok += 1;
            }
            _ => {
                unexpected_traps += 1;
            }
        }
        wall_samples.push(elapsed_us);
        overshoot_samples.push(elapsed_us.saturating_sub(deadline_us));
    }

    Ok(EpochScenarioResult {
        workload: "mutual_recursion_no_loops",
        deadline_ms,
        trials,
        interrupted_ok,
        unexpected_traps,
        wall_elapsed: summarize_us(wall_samples),
        overshoot_beyond_deadline: summarize_us(overshoot_samples),
    })
}

fn run_concurrent_isolation(
    engine_overdue: Engine,
    engine_healthy: Engine,
    mode: &'static str,
    pairs: usize,
) -> Result<ConcurrentIsolationResult> {
    let spin_mod = Module::new(&engine_overdue, TIGHT_LOOP_WAT)?;
    let work_mod = Module::new(&engine_healthy, HEALTHY_COMPUTE_WAT)?;

    // Compute golden checksum once with generous deadline.
    let expected_checksum = {
        let mut store = Store::new(&engine_healthy, ());
        store.set_epoch_deadline(5_000);
        let inst = Instance::new(&mut store, &work_mod, &[])?;
        let f = inst.get_typed_func::<i32, i64>(&mut store, "work")?;
        f.call(&mut store, 3_000_000)?
    };

    let mut overdue_interrupted_ok = 0usize;
    let mut healthy_completed_ok = 0usize;
    let mut healthy_false_kills = 0usize;
    let mut checksum_consistent = true;

    for _ in 0..pairs {
        let barrier = Arc::new(std::sync::Barrier::new(2));

        let b_a = Arc::clone(&barrier);
        let eng_a = engine_overdue.clone();
        let mod_a = spin_mod.clone();
        let t_overdue = thread::spawn(move || -> bool {
            let mut store = Store::new(&eng_a, ());
            store.set_epoch_deadline(5);
            let Ok(inst) = Instance::new(&mut store, &mod_a, &[]) else {
                return false;
            };
            let Ok(f) = inst.get_typed_func::<(), ()>(&mut store, "spin") else {
                return false;
            };
            b_a.wait();
            match f.call(&mut store, ()) {
                Err(err) => err.downcast_ref::<Trap>() == Some(&Trap::Interrupt),
                Ok(()) => false,
            }
        });

        let b_b = Arc::clone(&barrier);
        let eng_b = engine_healthy.clone();
        let mod_b = work_mod.clone();
        let t_healthy = thread::spawn(move || -> Result<i64, Option<Trap>> {
            let mut store = Store::new(&eng_b, ());
            store.set_epoch_deadline(500);
            let inst = Instance::new(&mut store, &mod_b, &[]).map_err(|_| None)?;
            let f = inst
                .get_typed_func::<i32, i64>(&mut store, "work")
                .map_err(|_| None)?;
            b_b.wait();
            f.call(&mut store, 3_000_000)
                .map_err(|err| err.downcast_ref::<Trap>().copied())
        });

        let overdue_ok = t_overdue.join().unwrap_or(false);
        let healthy_res = t_healthy.join().unwrap_or(Err(None));

        if overdue_ok {
            overdue_interrupted_ok += 1;
        }
        match healthy_res {
            Ok(checksum) => {
                healthy_completed_ok += 1;
                if checksum != expected_checksum {
                    checksum_consistent = false;
                }
            }
            Err(Some(Trap::Interrupt)) => {
                healthy_false_kills += 1;
            }
            Err(_) => {
                checksum_consistent = false;
            }
        }
    }

    Ok(ConcurrentIsolationResult {
        mode,
        pairs,
        overdue_interrupted_ok,
        healthy_completed_ok,
        healthy_false_kills,
        checksum_consistent,
    })
}

/// Runs the complete Spike 2 `epochs` probe under Wasmtime 51.0.0 `Strategy::Winch`.
pub fn run_epochs_probe(trials: usize) -> Result<EpochProbeReport> {
    let shared_engine = build_winch_epoch_engine()?;
    let isolated_engine_a = build_winch_epoch_engine()?;
    let isolated_engine_b = build_winch_epoch_engine()?;

    let loop_mod = Module::new(&shared_engine, TIGHT_LOOP_WAT)?;
    let rec_mod = Module::new(&shared_engine, MUTUAL_RECURSION_WAT)?;

    // Dedicated 1ms ticker driving the shared engine and isolated_engine_a (NOT isolated_engine_b).
    let ticker = EpochTicker::start(
        vec![shared_engine.clone(), isolated_engine_a.clone()],
        Duration::from_millis(1),
    );

    // Warm up one tick so the ticker thread is scheduled before trial 0.
    thread::sleep(Duration::from_millis(2));

    let scenarios = vec![
        run_loop_trials(&shared_engine, &loop_mod, 5, trials)?,
        run_loop_trials(&shared_engine, &loop_mod, 10, trials)?,
        run_mutual_recursion_trials(&shared_engine, &rec_mod, 5, trials)?,
        run_mutual_recursion_trials(&shared_engine, &rec_mod, 10, trials)?,
    ];

    let pairs = trials.clamp(4, 20);
    let concurrent_shared_engine = run_concurrent_isolation(
        shared_engine.clone(),
        shared_engine.clone(),
        "shared_engine_per_store_deadlines",
        pairs,
    )?;

    let concurrent_isolated_engines = run_concurrent_isolation(
        isolated_engine_a,
        isolated_engine_b,
        "isolated_engine_per_thread",
        pairs,
    )?;

    let measured_ticker_mean_us = ticker.measured_tick_mean_us();
    drop(ticker);

    let all_scenarios_ok = scenarios
        .iter()
        .all(|s| s.interrupted_ok == s.trials && s.unexpected_traps == 0);
    let shared_ok = concurrent_shared_engine.overdue_interrupted_ok
        == concurrent_shared_engine.pairs
        && concurrent_shared_engine.healthy_completed_ok == concurrent_shared_engine.pairs
        && concurrent_shared_engine.healthy_false_kills == 0
        && concurrent_shared_engine.checksum_consistent;
    let isolated_ok = concurrent_isolated_engines.overdue_interrupted_ok
        == concurrent_isolated_engines.pairs
        && concurrent_isolated_engines.healthy_completed_ok == concurrent_isolated_engines.pairs
        && concurrent_isolated_engines.healthy_false_kills == 0
        && concurrent_isolated_engines.checksum_consistent;

    Ok(EpochProbeReport {
        winch_epoch_config_accepted: true,
        ticker_interval_ms: 1,
        measured_ticker_mean_us,
        scenarios,
        concurrent_shared_engine,
        concurrent_isolated_engines,
        passed: all_scenarios_ok && shared_ok && isolated_ok,
    })
}
