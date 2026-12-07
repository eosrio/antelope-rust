//! High-speed in-process deterministic property / invariant fuzzer with snapshot isolation
//! and minimal counterexample shrinking.
//!
//! Uses a deterministic `xorshift64` PRNG paired with [`PlaygroundSandbox::take_snapshot`] /
//! [`PlaygroundSandbox::revert_snapshot`] so every invariant violation reports:
//! - the exact deterministic `seed`,
//! - the minimal reproducing [`ActionRequest`] sequence (shrunk via delta debugging),
//! - the failing [`InvariantRule`] and explanation, and
//! - the exact ABI-decoded [`TableRowDiff`] state diffs!

use std::collections::BTreeMap;
use std::time::Instant;

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::sandbox::{
    AccountRamDelta, ActionAuthorization, ActionRequest, ExecutionReport, ExecutionStatus,
    PlaygroundSandbox, TableRowDiff,
};

const FUZZ_SNAPSHOT_LABEL: &str = "__fuzzer_baseline";

fn default_weight() -> u32 {
    1
}

fn default_shrink() -> bool {
    true
}

/// Parameter generator specification for one ABI action argument in [`FuzzActionSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FuzzParamSpec {
    /// Uses the currently selected signing actor for this action.
    Actor,
    /// Randomly picks any actor from [`FuzzConfig::actors`].
    AnyActor,
    /// Randomly picks a different actor from the signing actor (falls back to `Actor` if only 1 actor).
    OtherActor,
    /// Signed integer in `[min, max]` inclusive with edge-value boundary bias.
    IntRange { min: i64, max: i64 },
    /// Unsigned integer in `[min, max]` inclusive with edge-value boundary bias.
    UintRange { min: u64, max: u64 },
    /// Uniformly picks one JSON value from a fixed candidate list.
    OneOf { values: Vec<Value> },
    /// Always emits a constant JSON value.
    Const { value: Value },
    /// Formats an Antelope asset string (e.g. `"1.2500 EOS"`) with smallest units in `[min_units, max_units]`.
    AssetRange {
        min_units: i64,
        max_units: i64,
        precision: u8,
        symbol: String,
    },
}

/// Weighted contract action generator entry for [`FuzzConfig`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzActionSpec {
    /// Target contract account.
    pub account: String,
    /// Target action name.
    pub action: String,
    /// Optional action-specific actor pool (defaults to [`FuzzConfig::actors`] when empty).
    #[serde(default)]
    pub actors: Vec<String>,
    /// Argument name -> parameter generator map (encoded into `args_json`).
    #[serde(default)]
    pub params: BTreeMap<String, FuzzParamSpec>,
    /// Relative sampling weight (defaults to `1`).
    #[serde(default = "default_weight")]
    pub weight: u32,
}

/// Expressive JSON-serializable property / invariant rule checked during fuzzing.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum InvariantRule {
    /// Sum of numeric `field` across all rows in `(code, scope, table)` must never exceed `max_sum`.
    TableSumLte {
        code: String,
        scope: String,
        table: String,
        field: String,
        max_sum: i128,
    },
    /// Numeric `field` in every row of `(code, scope, table)` must be `>= 0`.
    TableFieldNonNegative {
        code: String,
        scope: String,
        table: String,
        field: String,
    },
    /// Total row count in `(code, scope, table)` must not exceed `max_rows`.
    RowCountLte {
        code: String,
        scope: String,
        table: String,
        max_rows: usize,
    },
    /// Speculatively simulating `(account, action, args_json)` authorized solely by
    /// `forbidden_actor@active` MUST NEVER succeed (`status != Executed`).
    ActionMustReject {
        account: String,
        action: String,
        forbidden_actor: String,
        args_json: Value,
    },
    /// Only clean `Executed` or `Rejected` (`eosio_assert` / auth / RAM) outcomes are permitted;
    /// zero hard WASM runtime traps (`MemoryOutOfBounds`, `IntegerDivisionByZero`, `Unreachable`, etc.).
    NoUnexpectedTraps,
}

/// Configuration for running [`InvariantFuzzer::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzConfig {
    /// Deterministic PRNG seed (`xorshift64`).
    pub seed: u64,
    /// Number of randomized action sequences to execute from baseline state.
    pub iterations: usize,
    /// Maximum number of actions per sequence.
    pub max_seq_len: usize,
    /// Default pool of signing actors (must exist in sandbox keyring).
    pub actors: Vec<String>,
    /// Action generators sampled during each sequence.
    pub action_generators: Vec<FuzzActionSpec>,
    /// Invariants verified after every step.
    pub invariants: Vec<InvariantRule>,
    /// When `true` (default), delta-debugs any failing sequence down to a minimal reproducer.
    #[serde(default = "default_shrink")]
    pub shrink_counterexample: bool,
}

/// Recorded step in a failing counterexample trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzStepTrace {
    pub step_index: usize,
    pub request: ActionRequest,
    pub status: ExecutionStatus,
    pub console: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub trap_kind: Option<String>,
    pub state_diffs: Vec<TableRowDiff>,
    pub ram_deltas: Vec<AccountRamDelta>,
}

/// Detailed description of the violated invariant and associated state diff.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InvariantViolation {
    pub invariant_index: usize,
    pub invariant: InvariantRule,
    pub reason: String,
    /// State diffs directly associated with the failure (from the failing step or from the
    /// speculative exploit execution of `ActionMustReject`).
    pub state_diffs: Vec<TableRowDiff>,
}

/// Minimal deterministic reproducing counterexample returned when fuzzing detects a bug.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzCounterexample {
    pub seed: u64,
    pub failing_iteration: usize,
    pub original_sequence_len: usize,
    pub minimized_sequence_len: usize,
    pub actions: Vec<ActionRequest>,
    pub step_traces: Vec<FuzzStepTrace>,
    pub violation: InvariantViolation,
}

/// Complete JSON-serializable report returned by [`InvariantFuzzer::run`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzReport {
    pub passed: bool,
    pub seed: u64,
    pub iterations_run: usize,
    pub total_actions_executed: usize,
    pub elapsed_ms: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub counterexample: Option<FuzzCounterexample>,
}

/// Deterministic `xorshift64` PRNG (zero external RNG dependencies, 100% reproducible).
#[derive(Debug, Clone, Copy)]
pub struct Xorshift64 {
    state: u64,
}

impl Xorshift64 {
    /// Initializes the PRNG from `seed` (mapping `0` to a non-zero Weyl constant).
    #[must_use]
    pub const fn new(seed: u64) -> Self {
        Self {
            state: if seed == 0 {
                0x9E37_79B9_7F4A_7C15
            } else {
                seed
            },
        }
    }

    /// Generates the next pseudo-random `u64`.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.state;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.state = x;
        x
    }

    /// Generates a pseudo-random `usize` in `0..upper` (`upper > 0`).
    pub fn gen_range_usize(&mut self, upper: usize) -> usize {
        if upper <= 1 {
            return 0;
        }
        (self.next_u64() as usize) % upper
    }

    /// Generates a pseudo-random `u64` in `[min, max]` inclusive.
    pub fn gen_range_u64(&mut self, min: u64, max: u64) -> u64 {
        if min >= max {
            return min;
        }
        let span = max.wrapping_sub(min);
        if span == u64::MAX {
            self.next_u64()
        } else {
            min.wrapping_add(self.next_u64() % (span + 1))
        }
    }

    /// Generates a pseudo-random `i64` in `[min, max]` inclusive.
    pub fn gen_range_i64(&mut self, min: i64, max: i64) -> i64 {
        if min >= max {
            return min;
        }
        let span = max.abs_diff(min);
        let offset = if span == u64::MAX {
            self.next_u64()
        } else {
            self.next_u64() % (span + 1)
        };
        min.wrapping_add_unsigned(offset)
    }
}

/// High-speed in-process smart contract property / invariant fuzzer.
pub struct InvariantFuzzer;

impl InvariantFuzzer {
    /// Executes up to `config.iterations` randomized action sequences against `sandbox`,
    /// resetting to a baseline snapshot between every sequence and leaving `sandbox` cleanly
    /// restored to baseline upon completion.
    pub fn run(sandbox: &mut PlaygroundSandbox, config: &FuzzConfig) -> Result<FuzzReport> {
        if config.iterations == 0 {
            bail!("FuzzConfig.iterations must be > 0");
        }
        if config.invariants.is_empty() {
            bail!("FuzzConfig.invariants must contain at least one invariant rule");
        }
        if config.actors.is_empty() && config.action_generators.iter().any(|g| g.actors.is_empty())
        {
            bail!("FuzzConfig.actors must be non-empty when an action generator has no actor list");
        }

        let t0 = Instant::now();
        let mut rng = Xorshift64::new(config.seed);
        let total_weight: u64 = config
            .action_generators
            .iter()
            .map(|g| u64::from(g.weight.max(1)))
            .sum();

        sandbox.take_snapshot(FUZZ_SNAPSHOT_LABEL)?;
        let run_result = Self::run_loop(sandbox, config, &mut rng, total_weight, t0);

        // Always restore the sandbox to baseline and clean up our internal snapshot label!
        let _ = sandbox.revert_snapshot(FUZZ_SNAPSHOT_LABEL);
        sandbox.delete_snapshot(FUZZ_SNAPSHOT_LABEL);

        run_result
    }

    fn run_loop(
        sandbox: &mut PlaygroundSandbox,
        config: &FuzzConfig,
        rng: &mut Xorshift64,
        total_weight: u64,
        t0: Instant,
    ) -> Result<FuzzReport> {
        let mut total_actions_executed = 0usize;

        for iter_idx in 0..config.iterations {
            sandbox.revert_snapshot(FUZZ_SNAPSHOT_LABEL)?;

            // Check baseline invariants on iteration 0 in case the initial state already fails.
            if iter_idx == 0
                && let Some(violation) = check_invariants(sandbox, &config.invariants, None)?
            {
                return Ok(FuzzReport {
                    passed: false,
                    seed: config.seed,
                    iterations_run: 1,
                    total_actions_executed,
                    elapsed_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
                    counterexample: Some(FuzzCounterexample {
                        seed: config.seed,
                        failing_iteration: 0,
                        original_sequence_len: 0,
                        minimized_sequence_len: 0,
                        actions: Vec::new(),
                        step_traces: Vec::new(),
                        violation,
                    }),
                });
            }

            if config.action_generators.is_empty() || config.max_seq_len == 0 {
                continue;
            }

            let seq_len = 1 + rng.gen_range_usize(config.max_seq_len);
            let mut sequence: Vec<ActionRequest> = Vec::with_capacity(seq_len);

            for _step in 0..seq_len {
                let req = generate_action(config, rng, total_weight)?;
                let report = sandbox.execute_action(req.clone())?;
                total_actions_executed += 1;
                sequence.push(req);

                if let Some(violation) =
                    check_invariants(sandbox, &config.invariants, Some(&report))?
                {
                    let original_len = sequence.len();
                    let target_inv_idx = violation.invariant_index;

                    let minimized = if config.shrink_counterexample {
                        shrink_sequence(sandbox, &sequence, &config.invariants, target_inv_idx)?
                    } else {
                        sequence
                    };

                    // Replay the final minimized sequence cleanly from baseline to collect exact traces.
                    let (step_traces, final_violation) = replay_and_capture(
                        sandbox,
                        &minimized,
                        &config.invariants,
                        target_inv_idx,
                    )?
                    .unwrap_or_else(|| (Vec::new(), violation));

                    return Ok(FuzzReport {
                        passed: false,
                        seed: config.seed,
                        iterations_run: iter_idx + 1,
                        total_actions_executed,
                        elapsed_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
                        counterexample: Some(FuzzCounterexample {
                            seed: config.seed,
                            failing_iteration: iter_idx,
                            original_sequence_len: original_len,
                            minimized_sequence_len: minimized.len(),
                            actions: minimized,
                            step_traces,
                            violation: final_violation,
                        }),
                    });
                }
            }
        }

        Ok(FuzzReport {
            passed: true,
            seed: config.seed,
            iterations_run: config.iterations,
            total_actions_executed,
            elapsed_ms: u64::try_from(t0.elapsed().as_millis()).unwrap_or(u64::MAX),
            counterexample: None,
        })
    }
}

fn generate_action(
    config: &FuzzConfig,
    rng: &mut Xorshift64,
    total_weight: u64,
) -> Result<ActionRequest> {
    let pick = rng.next_u64() % total_weight.max(1);
    let mut acc = 0u64;
    let mut spec = &config.action_generators[0];
    for candidate in &config.action_generators {
        acc += u64::from(candidate.weight.max(1));
        if pick < acc {
            spec = candidate;
            break;
        }
    }

    let actor_pool = if spec.actors.is_empty() {
        &config.actors
    } else {
        &spec.actors
    };
    let actor = actor_pool[rng.gen_range_usize(actor_pool.len())].clone();

    let mut args_obj = Map::new();
    for (param_name, param_spec) in &spec.params {
        let val = generate_param_value(param_spec, &actor, &config.actors, rng)?;
        args_obj.insert(param_name.clone(), val);
    }

    Ok(ActionRequest {
        account: spec.account.clone(),
        action: spec.action.clone(),
        actor: Some(actor.clone()),
        authorization: vec![ActionAuthorization::active(actor)],
        args_json: Some(Value::Object(args_obj)),
        hex_data: None,
        verify_lockstep: false,
    })
}

fn generate_param_value(
    spec: &FuzzParamSpec,
    actor: &str,
    all_actors: &[String],
    rng: &mut Xorshift64,
) -> Result<Value> {
    match spec {
        FuzzParamSpec::Actor => Ok(Value::String(actor.to_owned())),
        FuzzParamSpec::AnyActor => {
            if all_actors.is_empty() {
                Ok(Value::String(actor.to_owned()))
            } else {
                Ok(Value::String(
                    all_actors[rng.gen_range_usize(all_actors.len())].clone(),
                ))
            }
        }
        FuzzParamSpec::OtherActor => {
            let others: Vec<&String> = all_actors.iter().filter(|a| a.as_str() != actor).collect();
            if others.is_empty() {
                Ok(Value::String(actor.to_owned()))
            } else {
                Ok(Value::String(
                    others[rng.gen_range_usize(others.len())].clone(),
                ))
            }
        }
        FuzzParamSpec::IntRange { min, max } => {
            let v = sample_biased_i64(*min, *max, rng);
            Ok(Value::Number(v.into()))
        }
        FuzzParamSpec::UintRange { min, max } => {
            let v = sample_biased_u64(*min, *max, rng);
            Ok(Value::Number(v.into()))
        }
        FuzzParamSpec::OneOf { values } => {
            if values.is_empty() {
                bail!("FuzzParamSpec::OneOf requires at least one candidate value");
            }
            Ok(values[rng.gen_range_usize(values.len())].clone())
        }
        FuzzParamSpec::Const { value } => Ok(value.clone()),
        FuzzParamSpec::AssetRange {
            min_units,
            max_units,
            precision,
            symbol,
        } => {
            let units = sample_biased_i64(*min_units, *max_units, rng);
            Ok(Value::String(format_asset_units(units, *precision, symbol)))
        }
    }
}

fn sample_biased_i64(min: i64, max: i64, rng: &mut Xorshift64) -> i64 {
    if min >= max {
        return min;
    }
    if rng.next_u64().is_multiple_of(4) {
        let mut edges = Vec::with_capacity(5);
        edges.push(min);
        edges.push(max);
        if min < 0 && max > 0 {
            edges.push(0);
        }
        if min < 1 && max > 1 {
            edges.push(1);
        }
        if let Some(m1) = min.checked_add(1)
            && m1 < max
        {
            edges.push(m1);
        }
        return edges[rng.gen_range_usize(edges.len())];
    }
    rng.gen_range_i64(min, max)
}

fn sample_biased_u64(min: u64, max: u64, rng: &mut Xorshift64) -> u64 {
    if min >= max {
        return min;
    }
    if rng.next_u64().is_multiple_of(4) {
        let mut edges = Vec::with_capacity(4);
        edges.push(min);
        edges.push(max);
        if min < 1 && max > 1 {
            edges.push(1);
        }
        if let Some(m1) = min.checked_add(1)
            && m1 < max
        {
            edges.push(m1);
        }
        return edges[rng.gen_range_usize(edges.len())];
    }
    rng.gen_range_u64(min, max)
}

fn format_asset_units(units: i64, precision: u8, symbol: &str) -> String {
    let sign = if units < 0 { "-" } else { "" };
    let abs = units.unsigned_abs();
    if precision == 0 {
        return format!("{sign}{abs} {symbol}");
    }
    let scale = 10u64.pow(u32::from(precision.min(18)));
    let int_part = abs / scale;
    let frac_part = abs % scale;
    let width = usize::from(precision.min(18));
    format!("{sign}{int_part}.{frac_part:0width$} {symbol}")
}

fn check_invariants(
    sandbox: &mut PlaygroundSandbox,
    invariants: &[InvariantRule],
    last_report: Option<&ExecutionReport>,
) -> Result<Option<InvariantViolation>> {
    for (idx, rule) in invariants.iter().enumerate() {
        if let Some(violation) = check_single_invariant(sandbox, idx, rule, last_report)? {
            return Ok(Some(violation));
        }
    }
    Ok(None)
}

fn check_single_invariant(
    sandbox: &mut PlaygroundSandbox,
    idx: usize,
    rule: &InvariantRule,
    last_report: Option<&ExecutionReport>,
) -> Result<Option<InvariantViolation>> {
    match rule {
        InvariantRule::NoUnexpectedTraps => {
            if let Some(rep) = last_report
                && rep.status == ExecutionStatus::Trapped
            {
                let trap = rep.trap_kind.as_deref().unwrap_or("WASM trap");
                let err = rep.error.as_deref().unwrap_or("unknown trap");
                return Ok(Some(InvariantViolation {
                    invariant_index: idx,
                    invariant: rule.clone(),
                    reason: format!("unexpected WASM trap ({trap}): {err}"),
                    state_diffs: rep.state_diffs.clone(),
                }));
            }
            Ok(None)
        }
        InvariantRule::RowCountLte {
            code,
            scope,
            table,
            max_rows,
        } => {
            let limit = u32::try_from(max_rows.saturating_add(1).min(1_000)).unwrap_or(1_000);
            let res = sandbox.query_table(code, scope, table, limit)?;
            let count = res.rows.len();
            if count > *max_rows || (count == *max_rows && res.more) {
                return Ok(Some(InvariantViolation {
                    invariant_index: idx,
                    invariant: rule.clone(),
                    reason: format!(
                        "table {code}::{table} (scope '{scope}') row count ({count}{}) exceeds max_rows ({max_rows})",
                        if res.more { "+" } else { "" }
                    ),
                    state_diffs: last_report
                        .map(|r| r.state_diffs.clone())
                        .unwrap_or_default(),
                }));
            }
            Ok(None)
        }
        InvariantRule::TableFieldNonNegative {
            code,
            scope,
            table,
            field,
        } => {
            let res = sandbox.query_table(code, scope, table, 1_000)?;
            for row in &res.rows {
                let Some(json) = row.json.as_ref() else {
                    continue;
                };
                if let Some(val) = extract_field_i128(json, field)
                    && val < 0
                {
                    return Ok(Some(InvariantViolation {
                        invariant_index: idx,
                        invariant: rule.clone(),
                        reason: format!(
                            "table {code}::{table} (scope '{scope}', pk={}) has negative field '{field}' = {val}",
                            row.primary_key
                        ),
                        state_diffs: last_report
                            .map(|r| r.state_diffs.clone())
                            .unwrap_or_default(),
                    }));
                }
            }
            Ok(None)
        }
        InvariantRule::TableSumLte {
            code,
            scope,
            table,
            field,
            max_sum,
        } => {
            let res = sandbox.query_table(code, scope, table, 1_000)?;
            let mut sum: i128 = 0;
            for row in &res.rows {
                let Some(json) = row.json.as_ref() else {
                    continue;
                };
                if let Some(val) = extract_field_i128(json, field) {
                    sum = sum.saturating_add(val);
                }
            }
            if sum > *max_sum {
                return Ok(Some(InvariantViolation {
                    invariant_index: idx,
                    invariant: rule.clone(),
                    reason: format!(
                        "sum of '{field}' across {code}::{table} (scope '{scope}') is {sum}, exceeding max_sum ({max_sum})"
                    ),
                    state_diffs: last_report
                        .map(|r| r.state_diffs.clone())
                        .unwrap_or_default(),
                }));
            }
            Ok(None)
        }
        InvariantRule::ActionMustReject {
            account,
            action,
            forbidden_actor,
            args_json,
        } => {
            let probe = ActionRequest {
                account: account.clone(),
                action: action.clone(),
                actor: Some(forbidden_actor.clone()),
                authorization: vec![ActionAuthorization::active(forbidden_actor.clone())],
                args_json: Some(args_json.clone()),
                hex_data: None,
                verify_lockstep: false,
            };
            let sim = sandbox.simulate_action(probe)?;
            if sim.status == ExecutionStatus::Executed {
                return Ok(Some(InvariantViolation {
                    invariant_index: idx,
                    invariant: rule.clone(),
                    reason: format!(
                        "forbidden actor '{forbidden_actor}' unexpectedly succeeded calling {account}::{action} with args {args_json}"
                    ),
                    state_diffs: sim.state_diffs,
                }));
            }
            Ok(None)
        }
    }
}

/// Greedy delta-debugging shrinker reducing a failing sequence to a minimal reproducer.
fn shrink_sequence(
    sandbox: &mut PlaygroundSandbox,
    original: &[ActionRequest],
    invariants: &[InvariantRule],
    target_inv_idx: usize,
) -> Result<Vec<ActionRequest>> {
    // First test whether empty sequence already reproduces the failure.
    if replay_triggers_invariant(sandbox, &[], invariants, target_inv_idx)? {
        return Ok(Vec::new());
    }

    let mut current = original.to_vec();
    let mut improved = true;
    while improved && current.len() > 1 {
        improved = false;
        // Try dropping each step; prefer shorter prefixes/subsequences.
        for remove_idx in 0..current.len() {
            let mut candidate = Vec::with_capacity(current.len() - 1);
            candidate.extend_from_slice(&current[..remove_idx]);
            candidate.extend_from_slice(&current[remove_idx + 1..]);
            if replay_triggers_invariant(sandbox, &candidate, invariants, target_inv_idx)? {
                current = candidate;
                improved = true;
                break;
            }
        }
    }
    Ok(current)
}

fn replay_triggers_invariant(
    sandbox: &mut PlaygroundSandbox,
    seq: &[ActionRequest],
    invariants: &[InvariantRule],
    target_inv_idx: usize,
) -> Result<bool> {
    sandbox.revert_snapshot(FUZZ_SNAPSHOT_LABEL)?;
    let rule = &invariants[target_inv_idx];
    if seq.is_empty() {
        return Ok(check_single_invariant(sandbox, target_inv_idx, rule, None)?.is_some());
    }
    for req in seq {
        let rep = sandbox.execute_action(req.clone())?;
        if check_single_invariant(sandbox, target_inv_idx, rule, Some(&rep))?.is_some() {
            return Ok(true);
        }
    }
    Ok(false)
}

fn replay_and_capture(
    sandbox: &mut PlaygroundSandbox,
    seq: &[ActionRequest],
    invariants: &[InvariantRule],
    target_inv_idx: usize,
) -> Result<Option<(Vec<FuzzStepTrace>, InvariantViolation)>> {
    sandbox.revert_snapshot(FUZZ_SNAPSHOT_LABEL)?;
    let rule = &invariants[target_inv_idx];
    if seq.is_empty() {
        return Ok(
            check_single_invariant(sandbox, target_inv_idx, rule, None)?.map(|v| (Vec::new(), v))
        );
    }
    let mut traces = Vec::with_capacity(seq.len());
    for (step_index, req) in seq.iter().enumerate() {
        let rep = sandbox.execute_action(req.clone())?;
        traces.push(FuzzStepTrace {
            step_index,
            request: req.clone(),
            status: rep.status,
            console: rep.console.clone(),
            error: rep.error.clone(),
            trap_kind: rep.trap_kind.clone(),
            state_diffs: rep.state_diffs.clone(),
            ram_deltas: rep.ram_deltas.clone(),
        });
        if let Some(v) = check_single_invariant(sandbox, target_inv_idx, rule, Some(&rep))? {
            return Ok(Some((traces, v)));
        }
    }
    Ok(None)
}

/// Extracts an integer value (`i128`) from an ABI-decoded JSON row field, supporting:
/// - flat or dot-separated paths (`"balance"`, `"nested.amount"`),
/// - JSON numbers (`42`, `-5`),
/// - numeric strings (`"42"`, `"-5"` — used by `rs_abieos` for `int64`/`uint64`), and
/// - Antelope asset strings (`"12.3400 EOS"` -> `123400`, `"-1.0000 EOS"` -> `-10000`).
pub fn extract_field_i128(row: &Value, field_path: &str) -> Option<i128> {
    let mut cur = row;
    for segment in field_path.split('.') {
        cur = cur.get(segment)?;
    }
    parse_json_i128(cur)
}

fn parse_json_i128(val: &Value) -> Option<i128> {
    match val {
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                Some(i128::from(i))
            } else {
                n.as_u64().map(i128::from)
            }
        }
        Value::String(s) => {
            let trimmed = s.trim();
            if let Ok(i) = trimmed.parse::<i128>() {
                return Some(i);
            }
            // Attempt Antelope asset format: "<amount>[.<frac>] <SYMBOL>"
            let num_part = trimmed.split_whitespace().next()?;
            parse_decimal_units(num_part)
        }
        _ => None,
    }
}

fn parse_decimal_units(s: &str) -> Option<i128> {
    let (neg, unsigned) = match s.strip_prefix('-') {
        Some(rest) => (true, rest),
        None => (false, s.strip_prefix('+').unwrap_or(s)),
    };
    let (int_str, frac_str) = match unsigned.split_once('.') {
        Some((i, f)) => (i, f),
        None => (unsigned, ""),
    };
    if int_str.is_empty() || !int_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if !frac_str.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let int_val = int_str.parse::<i128>().ok()?;
    let scale = 10i128.checked_pow(u32::try_from(frac_str.len()).ok()?)?;
    let frac_val = if frac_str.is_empty() {
        0
    } else {
        frac_str.parse::<i128>().ok()?
    };
    let combined = int_val.checked_mul(scale)?.checked_add(frac_val)?;
    Some(if neg { -combined } else { combined })
}
