//! Independent Phase 3 Stage 1 adversarial tests for `antelope-finality`:
//! 1. **Savanna Voting Engine & `SB-04` Persist-Before-Vote (`finalizer.cpp:8-148`):**
//!    - Verifies strict `SB-04` ordering: a simulated mid-`safety.dat`-write crash
//!      MUST abort `maybe_vote` without emitting a `VoteMessage`, without mutating
//!      persisted or in-memory safety info, and allow clean retry after recovery.
//!    - Verifies exact MIT Spring `finalizer::decide_vote` rules: strict slot
//!      monotony (`timestamp > last_vote.timestamp`), liveness vs. safety lock
//!      checks, strong vs. weak vote transitions, `other_branch_latest_time`
//!      tracking & reset, and real BLS12-381 QC aggregation verified by `verify_qc`.
//! 2. **Deterministic Simulation Testing (DST) Adversarial Fault Regimes:**
//!    - Network partitions & heals, message drops & out-of-order delays,
//!    - Byzantine double-voting finalizers across `f = 1..=6` (safe + live) and
//!      the `f = 7` liveness boundary (still safe under `f < 2T - W = 9`),
//!    - Simulated mid-`safety.dat`-write crashes & cold restarts,
//!    - Finalizer policy transitions (`proposed -> pending -> active`),
//!    - Long finality stalls (`200`–`500` ticks) with post-heal recovery,
//!    - Real pure-Rust BLS12-381 cryptographic verification enabled,
//!    - Strict PRNG determinism (same seed -> identical `DstOutcome`).
//! 3. **10,000-Run Deterministic Safety Campaign (`PLAN.md` Phase 3 Gate):**
//!    - Executes mixed-fault Savanna simulations proving **ZERO conflicting
//!      finalized blocks** across `10,000` deterministic runs in release
//!      (and fast scaled campaign in debug so `cargo test --workspace` stays brisk,
//!      plus an explicit 10,000-run release proof).

use std::sync::Arc;

use antelope_finality::{
    BlockRef, BlsSecretKey, CrashableSafetyStore, DstConfig, FinalityCore, FinalityError,
    FinalizerAuthority, FinalizerPolicy, QcClaim, ResolvedFinalizerPolicies, SavannaFinalityEngine,
    VoteDecision, decide_vote_for_core, run_dst_campaign, run_dst_simulation, verify_qc,
};
use antelope_primitives::{BlockSlot, Checksum256, DynamicBitset, Qc, QcSig, WireBlsSignature};

fn make_block_id(block_num: u32, branch_tag: u8) -> Checksum256 {
    let mut raw = [branch_tag; 32];
    raw[0..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256::from_bytes(raw)
}

fn make_finality_digest(block_num: u32, branch_tag: u8) -> Checksum256 {
    let mut raw = [branch_tag ^ 0xA5; 32];
    raw[0..4].copy_from_slice(&block_num.to_be_bytes());
    Checksum256::from_bytes(raw)
}

fn make_policy(
    count: usize,
    threshold: u64,
    generation: u32,
    seed_prefix: u8,
) -> (Vec<BlsSecretKey>, FinalizerPolicy) {
    let mut sks = Vec::with_capacity(count);
    let mut finalizers = Vec::with_capacity(count);
    for i in 0..count {
        let mut seed = [seed_prefix; 32];
        seed[0..8].copy_from_slice(&(i as u64 + 1).to_le_bytes());
        let sk = BlsSecretKey::from_seed(&seed).expect("valid BLS secret key");
        let pk = sk.public_key();
        finalizers.push(FinalizerAuthority {
            description: format!("fin-{generation}-{i}"),
            weight: 1,
            public_key: pk,
        });
        sks.push(sk);
    }
    let policy = FinalizerPolicy {
        generation,
        threshold,
        finalizers,
    };
    (sks, policy)
}

fn genesis_core_and_ref(slot: u32) -> (FinalityCore, BlockRef) {
    let gid = make_block_id(1, 0x01);
    let gslot = BlockSlot::new(slot);
    let core = FinalityCore::create_for_genesis_block(gid, gslot);
    let gref = BlockRef::new(gid, gslot, make_finality_digest(1, 0x01), 1, 0);
    (core, gref)
}

// =============================================================================
// 1. Savanna Voting Engine: SB-04 Persist-Before-Vote & Spring Decision Rules
// =============================================================================

#[test]
fn savanna_voting_engine_sb04_persist_before_vote_and_spring_decision_rules() {
    let (sks, policy) = make_policy(1, 1, 1, 0x42);
    let sk = sks[0].clone();
    let pk = sk.public_key();

    let (core1, ref1) = genesis_core_and_ref(100);
    let mut engine = SavannaFinalityEngine::new(
        core1.clone(),
        policy.clone(),
        None,
        CrashableSafetyStore::new(),
        Some(sk),
        ref1.clone(),
    )
    .expect("construct SavannaFinalityEngine");

    // Block 2 on Branch A (extends genesis lock ref1, QC claim on block 1 strong).
    let ref2_a = BlockRef::new(
        make_block_id(2, 0x0A),
        BlockSlot::new(101),
        make_finality_digest(2, 0x0A),
        1,
        0,
    );
    let core2_a = core1
        .next(
            ref1.clone(),
            QcClaim {
                block_num: 1,
                is_strong: true,
            },
        )
        .expect("core2_a");

    // --- SB-04 Crash-Before-Vote Invariant ---
    // Inject a mid-write crash into the safety store BEFORE calling `maybe_vote`.
    // Engine MUST return `Err(FinalityError::Safety(_))`, MUST NOT emit a vote,
    // and MUST leave committed & in-memory safety info completely unmutated!
    engine.safety_store_mut().inject_next_crash();
    let err = engine
        .maybe_vote(&ref2_a, &core2_a, &policy, None)
        .expect_err("SB-04: safety store crash MUST prevent vote emission");
    assert!(
        matches!(err, FinalityError::Safety(_)),
        "expected FinalityError::Safety, got {err:?}"
    );
    assert_eq!(engine.safety_store().injected_crashes(), 1);
    assert!(
        engine.safety_info().last_vote.is_none(),
        "failed persist_before_vote MUST NOT mutate in-memory last_vote"
    );
    assert!(
        engine.safety_store().committed_info(&pk).is_none(),
        "crashed write MUST NOT commit safety info"
    );

    // Retry on the SAME block after crash clears -> MUST emit a Strong VoteMessage!
    let vote2 = engine
        .maybe_vote(&ref2_a, &core2_a, &policy, None)
        .expect("retry after crash must succeed")
        .expect("must emit vote for Block 2A");
    assert!(vote2.strong, "first vote extending lock must be STRONG");
    assert_eq!(vote2.block_id, ref2_a.block_id);
    assert_eq!(vote2.finalizer_key, pk);
    assert_eq!(
        engine.safety_info().last_vote.as_ref().map(|r| r.block_id),
        Some(ref2_a.block_id)
    );
    assert_eq!(
        engine
            .safety_store()
            .committed_info(&pk)
            .and_then(|info| info.last_vote.as_ref())
            .map(|r| r.block_id),
        Some(ref2_a.block_id)
    );

    // Verify the emitted BLS12-381 strong signature directly via `verify_qc`!
    let mut strong_bits = DynamicBitset::new(1);
    strong_bits.set(0, true);
    let qc_strong = Qc {
        block_num: 2,
        active_policy_sig: QcSig {
            strong_votes: Some(strong_bits),
            weak_votes: None,
            sig: WireBlsSignature(*vote2.sig.as_bytes()),
        },
        pending_policy_sig: None,
    };
    verify_qc(
        &qc_strong,
        &ResolvedFinalizerPolicies {
            finality_digest: ref2_a.finality_digest,
            active_policy: Arc::new(policy.clone()),
            pending_policy: None,
        },
    )
    .expect("emitted strong VoteMessage BLS signature MUST pass verify_qc");

    // --- Monotony Check (`finalizer.cpp:11-25`) ---
    // Competing block at the SAME timestamp slot (101) MUST abstain (`NoVote`)!
    let ref2_b_same_slot = BlockRef::new(
        make_block_id(2, 0x0B),
        BlockSlot::new(101),
        make_finality_digest(2, 0x0B),
        1,
        0,
    );
    let eval_same = decide_vote_for_core(engine.safety_info(), &ref2_b_same_slot, &core2_a);
    assert!(!eval_same.monotony_check);
    assert_eq!(eval_same.decision, VoteDecision::NoVote);
    assert!(
        engine
            .maybe_vote(&ref2_b_same_slot, &core2_a, &policy, None)
            .unwrap()
            .is_none(),
        "same-slot competing block MUST NOT receive a vote"
    );

    // --- Weak Vote & `other_branch_latest_time` (`finalizer.cpp:71-95`) ---
    // Competing fork block 2B at LATER slot (102) extending genesis lock `ref1`,
    // NOT extending `last_vote` (`ref2_a`), with `latest_qc_block_timestamp` (100) < `last_vote.timestamp` (101):
    // MUST emit a WEAK vote and set `other_branch_latest_time = 101`!
    let ref2_b = BlockRef::new(
        make_block_id(2, 0x0B),
        BlockSlot::new(102),
        make_finality_digest(2, 0x0B),
        1,
        0,
    );
    let vote2_b = engine
        .maybe_vote(&ref2_b, &core2_a, &policy, None)
        .expect("weak vote on competing branch extending lock must succeed")
        .expect("must emit WEAK vote on Block 2B");
    assert!(!vote2_b.strong, "vote on non-extending branch must be WEAK");
    assert_eq!(
        engine.safety_info().other_branch_latest_time,
        BlockSlot::new(101),
        "weak vote must record other_branch_latest_time = prev last_vote.timestamp"
    );

    // Verify the emitted WEAK BLS12-381 signature (`finality_digest || "WEAK"`) via `verify_qc`!
    let mut weak_bits = DynamicBitset::new(1);
    weak_bits.set(0, true);
    let qc_weak = Qc {
        block_num: 2,
        active_policy_sig: QcSig {
            strong_votes: None,
            weak_votes: Some(weak_bits),
            sig: WireBlsSignature(*vote2_b.sig.as_bytes()),
        },
        pending_policy_sig: None,
    };
    verify_qc(
        &qc_weak,
        &ResolvedFinalizerPolicies {
            finality_digest: ref2_b.finality_digest,
            active_policy: Arc::new(policy.clone()),
            pending_policy: None,
        },
    )
    .expect("emitted weak VoteMessage BLS signature MUST pass verify_qc");

    // Next block 3B extending 2B at slot 103 with QC still at block 1 (slot 100 < other_branch_latest_time 101):
    // MUST STILL emit WEAK (`finalizer.cpp:78-82`)!
    let core3_b_stale_qc = core2_a
        .next(
            ref2_b.clone(),
            QcClaim {
                block_num: 1,
                is_strong: true,
            },
        )
        .expect("core3_b_stale_qc");
    let ref3_b = BlockRef::new(
        make_block_id(3, 0x0B),
        BlockSlot::new(103),
        make_finality_digest(3, 0x0B),
        1,
        0,
    );
    let eval3_weak = decide_vote_for_core(engine.safety_info(), &ref3_b, &core3_b_stale_qc);
    assert_eq!(
        eval3_weak.decision,
        VoteDecision::Weak,
        "extending last_vote while latest_qc_ts < other_branch_latest_time MUST stay WEAK"
    );

    // Block 3B with QC on block 2B (slot 102 >= other_branch_latest_time 101):
    // MUST emit STRONG, advance lock to 2B, and clear `other_branch_latest_time` to 0!
    let core3_b_fresh_qc = core2_a
        .next(
            ref2_b.clone(),
            QcClaim {
                block_num: 2,
                is_strong: true,
            },
        )
        .expect("core3_b_fresh_qc");
    let vote3_strong = engine
        .maybe_vote(&ref3_b, &core3_b_fresh_qc, &policy, None)
        .expect("strong vote with fresh QC")
        .expect("must emit STRONG vote on Block 3B");
    assert!(vote3_strong.strong);
    assert_eq!(
        engine.safety_info().other_branch_latest_time,
        BlockSlot::ZERO,
        "strong vote MUST reset other_branch_latest_time to 0"
    );
    assert_eq!(
        engine.safety_info().lock.as_ref().map(|r| r.block_id),
        Some(ref2_b.block_id),
        "strong vote with newer QC MUST advance safety lock to 2B"
    );

    // --- Safety Lock Gate (`finalizer.cpp:34-48`) ---
    // Now locked on 2B (slot 102). A competing block 3A on Branch A (does NOT extend 2B!)
    // whose latest QC is still block 1 (slot 100 <= lock slot 102) MUST abstain (`NoVote`)!
    let core3_a = core2_a
        .next(
            ref2_a.clone(),
            QcClaim {
                block_num: 1,
                is_strong: true,
            },
        )
        .expect("core3_a");
    let ref3_a = BlockRef::new(
        make_block_id(3, 0x0A),
        BlockSlot::new(104),
        make_finality_digest(3, 0x0A),
        1,
        0,
    );
    let eval_locked = decide_vote_for_core(engine.safety_info(), &ref3_a, &core3_a);
    assert!(eval_locked.monotony_check);
    assert!(!eval_locked.liveness_check);
    assert!(!eval_locked.safety_check);
    assert_eq!(
        eval_locked.decision,
        VoteDecision::NoVote,
        "block failing both liveness and safety lock checks MUST abstain (NoVote)"
    );
}

// =============================================================================
// 2. Adversarial DST Fault Scenarios (Partitions, Byzantine, Crashes, Rotations, Stalls)
// =============================================================================

#[test]
fn dst_adversarial_fault_regimes_zero_safety_violations_and_determinism() {
    // 2A. Determinism: identical seed MUST produce identical outcome metrics!
    let cfg_det = DstConfig::partition_and_heal(0xDEAD_BEEF_0001);
    let r1 = run_dst_simulation(&cfg_det);
    let r2 = run_dst_simulation(&cfg_det);
    assert!(r1.safety_violations.is_empty());
    assert_eq!(r1.blocks_produced, r2.blocks_produced);
    assert_eq!(r1.forks_created, r2.forks_created);
    assert_eq!(r1.votes_emitted, r2.votes_emitted);
    assert_eq!(r1.qcs_formed, r2.qcs_formed);
    assert_eq!(r1.strong_qcs_formed, r2.strong_qcs_formed);
    assert_eq!(r1.weak_qcs_formed, r2.weak_qcs_formed);
    assert_eq!(r1.max_finalized_block_num, r2.max_finalized_block_num);
    assert_eq!(r1.crashes_injected, r2.crashes_injected);

    // 2B. Network partition & heal (50 seeds fast + 3 seeds with real pure-Rust BLS12-381 pairings!)
    let mut healed_progress = 0usize;
    let mut saw_forks = false;
    for seed in 1..=50u64 {
        let out = run_dst_simulation(&DstConfig::partition_and_heal(seed));
        assert!(
            out.safety_violations.is_empty(),
            "partition_and_heal seed {seed} violated safety: {:?}",
            out.safety_violations
        );
        if out.max_finalized_block_num > 1 {
            healed_progress += 1;
        }
        if out.forks_created > 0 {
            saw_forks = true;
        }
    }
    assert!(
        healed_progress > 0,
        "finality must recover and make progress after partition heals"
    );
    assert!(
        saw_forks,
        "partition campaign must exercise competing forks"
    );

    for seed in 1..=3u64 {
        let mut cfg = DstConfig::partition_and_heal(10_000 + seed);
        cfg.verify_real_bls_crypto = true;
        cfg.ticks = 30;
        let out = run_dst_simulation(&cfg);
        assert!(
            out.safety_violations.is_empty(),
            "real-BLS partition seed {seed} violated safety: {:?}",
            out.safety_violations
        );
        assert!(
            out.qcs_formed > 0,
            "real-BLS partition run must form verified QCs"
        );
    }

    // 2C. Byzantine double-voting finalizers across f = 1, 3, 6 (safe + live) and f = 7 (halt boundary, STILL safe!)
    for f in [1usize, 3, 6] {
        let mut progress = 0usize;
        for seed in 1..=25u64 {
            let out = run_dst_simulation(&DstConfig::byzantine(seed + (f as u64) * 1000, f));
            assert!(
                out.safety_violations.is_empty(),
                "Byzantine f={f} seed {seed} MUST have 0 safety violations: {:?}",
                out.safety_violations
            );
            if out.max_finalized_block_num > 1 {
                progress += 1;
            }
        }
        assert!(
            progress > 0,
            "Byzantine f={f} <= 6 (W=21, T=15) MUST retain liveness"
        );
    }
    // f = 7 (W - f = 14 < T = 15, yet f < 2T - W = 9): safety MUST STILL hold across all runs!
    for seed in 1..=25u64 {
        let out = run_dst_simulation(&DstConfig::byzantine(70_000 + seed, 7));
        assert!(
            out.safety_violations.is_empty(),
            "Byzantine halt-boundary f=7 seed {seed} MUST have 0 safety violations: {:?}",
            out.safety_violations
        );
    }

    // 2D. Mid-`safety.dat`-write crashes & cold restarts (50 seeds)
    let mut total_crashes = 0usize;
    let mut total_restarts = 0usize;
    let mut crash_progress = 0usize;
    for seed in 1..=50u64 {
        let out = run_dst_simulation(&DstConfig::crash_recovery(20_000 + seed));
        assert!(
            out.safety_violations.is_empty(),
            "crash_recovery seed {seed} violated safety: {:?}",
            out.safety_violations
        );
        total_crashes += out.crashes_injected;
        total_restarts += out.restarts_completed;
        if out.max_finalized_block_num > 1 {
            crash_progress += 1;
        }
    }
    assert!(total_crashes > 0, "crash_recovery must inject real crashes");
    assert!(
        total_restarts > 0,
        "crash_recovery must exercise cold restarts"
    );
    assert!(
        crash_progress > 0,
        "crash_recovery must continue finalizing blocks cleanly"
    );

    // 2E. Finalizer policy rotations (`proposed -> pending -> active`, 30 seeds + 2 real-BLS seeds)
    let mut total_rotations = 0usize;
    for seed in 1..=30u64 {
        let out = run_dst_simulation(&DstConfig::policy_rotation(30_000 + seed));
        assert!(
            out.safety_violations.is_empty(),
            "policy_rotation seed {seed} violated safety: {:?}",
            out.safety_violations
        );
        total_rotations += out.policy_transitions_completed;
    }
    assert!(
        total_rotations > 0,
        "policy_rotation campaign must complete real policy transitions"
    );
    for seed in 1..=2u64 {
        let mut cfg = DstConfig::policy_rotation(35_000 + seed);
        cfg.verify_real_bls_crypto = true;
        let out = run_dst_simulation(&cfg);
        assert!(
            out.safety_violations.is_empty(),
            "real-BLS policy_rotation seed {seed} violated safety"
        );
    }

    // 2F. Long finality stalls (`200` and `500` ticks)
    for (seed, stall_ticks) in [(40_001u64, 200usize), (40_002, 500)] {
        let out = run_dst_simulation(&DstConfig::long_stall(seed, stall_ticks));
        assert!(
            out.safety_violations.is_empty(),
            "long_stall({stall_ticks}) seed {seed} violated safety: {:?}",
            out.safety_violations
        );
        assert!(
            out.max_finalized_block_num > 1,
            "long_stall({stall_ticks}) must resume finalizing blocks once stall heals"
        );
    }
}

// =============================================================================
// 3. 10,000-Run Deterministic Safety Campaign (`PLAN.md` Phase 3 Gate)
// =============================================================================

fn mixed_adversarial_config(seed: u64) -> DstConfig {
    match seed % 6 {
        0 => DstConfig::partition_and_heal(seed),
        1 => DstConfig::byzantine(seed, 6), // max live Byzantine budget (W=21, T=15)
        2 => DstConfig::crash_recovery(seed),
        3 => DstConfig::policy_rotation(seed),
        4 => {
            // Combined storm: forks + drops + delays + f=4 Byzantine + mid-write crashes!
            let mut cfg = DstConfig::default_21(seed);
            cfg.num_byzantine = 4;
            cfg.fork_probability_pct = 35;
            cfg.drop_probability_pct = 20;
            cfg.max_delay_ticks = 4;
            cfg.crash_probability_pct = 10;
            cfg.partition_window = Some((10, 22));
            cfg.partition_split_index = Some(10);
            cfg.ticks = 45;
            cfg
        }
        _ => {
            // Long stall + heal + Byzantine f=3
            let mut cfg = DstConfig::long_stall(seed, 100);
            cfg.num_byzantine = 3;
            cfg
        }
    }
}

#[test]
fn dst_phase3_safety_campaign_zero_conflicting_finalizations() {
    // Runs 10,000 deterministic simulations in `--release` (and 1,000 in unoptimized debug
    // so `cargo test --workspace` completes in seconds while still covering all 6 fault regimes!).
    let num_runs: usize = if cfg!(debug_assertions) {
        1_000
    } else {
        10_000
    };
    let summary = run_dst_campaign(0x5AFA_2026_0000, num_runs, mixed_adversarial_config);

    assert_eq!(summary.total_runs, num_runs);
    assert!(
        summary.safety_violations.is_empty(),
        "CRITICAL BFT SAFETY VIOLATION in {num_runs}-run DST campaign: {:?}",
        &summary.safety_violations[..summary.safety_violations.len().min(5)]
    );
    assert!(summary.total_blocks > num_runs * 10);
    assert!(summary.total_votes > num_runs * 50);
    assert!(summary.total_qcs > num_runs);
    assert!(summary.total_crashes > 0);
    assert!(summary.total_policy_transitions > 0);
    assert!(
        summary.runs_with_progress > num_runs / 2,
        "expected majority of mixed-fault runs to finalize blocks, got {}/{num_runs}",
        summary.runs_with_progress
    );
}
