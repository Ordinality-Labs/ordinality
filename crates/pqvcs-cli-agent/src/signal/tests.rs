use std::time::{Duration, Instant};

use super::{compute_supervision_plan, DelegationBudget};

#[test]
fn supervision_plan_subtracts_startup_elapsed_from_delegation_budget() {
    let ttl = Duration::from_secs(4);
    // Simulate 1.2s spent signing/recording RUN_START and spawning child.
    let remaining = Duration::from_millis(2800);
    let (budget, limit, reason, grace) = compute_supervision_plan(ttl, remaining, None);

    // Reserve is min(2s, 4s / 4) = 1s; budget must be remaining - 1s = 1.8s.
    assert_eq!(budget, Duration::from_millis(1800));
    // Reported limit still reflects the configured TTL.
    assert_eq!(limit, ttl);
    assert_eq!(reason, "delegation ttl");
    assert_eq!(grace, Duration::from_millis(500));
    assert!(budget + grace < remaining);
}

#[test]
fn supervision_plan_saturates_budget_and_caps_grace_when_startup_nearly_exhausts_ttl() {
    let ttl = Duration::from_secs(2);
    // Reserve is 500ms, but only 150ms remain before expiry.
    let remaining = Duration::from_millis(150);
    let (budget, limit, reason, grace) = compute_supervision_plan(ttl, remaining, None);

    assert_eq!(budget, Duration::ZERO);
    assert_eq!(limit, ttl);
    assert_eq!(reason, "delegation ttl");
    assert!(grace <= remaining);
}

#[test]
fn supervision_plan_prefers_timeout_only_when_within_remaining_delegation_budget() {
    let ttl = Duration::from_secs(4);
    let remaining = Duration::from_millis(2500);
    // Reserve is 1s, so remaining delegation_budget is 1.5s.
    let (budget, limit, reason, grace) =
        compute_supervision_plan(ttl, remaining, Some(Duration::from_secs(1)));
    assert_eq!(budget, Duration::from_secs(1));
    assert_eq!(limit, Duration::from_secs(1));
    assert_eq!(reason, "timeout");
    assert!(budget + grace < remaining);

    // A 2s timeout exceeds the 1.5s remaining delegation budget, so delegation ttl wins.
    let (budget, limit, reason, grace) =
        compute_supervision_plan(ttl, remaining, Some(Duration::from_secs(2)));
    assert_eq!(budget, Duration::from_millis(1500));
    assert_eq!(limit, ttl);
    assert_eq!(reason, "delegation ttl");
    assert!(budget + grace < remaining);
}

#[test]
fn delegation_budget_remaining_respects_wall_clock_expiry() {
    let ttl = Duration::from_secs(4);
    let budget = DelegationBudget {
        ttl,
        not_before: 10_000,
        expiry: 14_000,
        started: Instant::now(),
    };
    assert_eq!(budget.remaining(12_500), Duration::from_millis(1500));
    assert_eq!(budget.remaining(15_000), Duration::ZERO);
}
