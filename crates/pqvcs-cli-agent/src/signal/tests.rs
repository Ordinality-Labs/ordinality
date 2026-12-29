use std::time::{Duration, Instant};

use pqvcs_cli_core::test_env::EnvGuard;

use super::{compute_supervision_plan, resolve_finalization_reserve, DelegationBudget};
use crate::prefs::AGENT_FINALIZATION_RESERVE_ENV;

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

#[test]
fn resolve_finalization_reserve_falls_back_on_unset_invalid_zero_or_out_of_range() {
    let ttl = Duration::from_secs(2);
    let default_reserve = Duration::from_millis(500);

    assert_eq!(resolve_finalization_reserve(ttl, None), default_reserve);
    assert_eq!(resolve_finalization_reserve(ttl, Some("")), default_reserve);
    assert_eq!(
        resolve_finalization_reserve(ttl, Some("abc")),
        default_reserve
    );
    assert_eq!(
        resolve_finalization_reserve(ttl, Some("-100")),
        default_reserve
    );
    assert_eq!(
        resolve_finalization_reserve(ttl, Some("0")),
        default_reserve
    );
    assert_eq!(
        resolve_finalization_reserve(ttl, Some("2001")),
        default_reserve
    );
    assert_eq!(
        resolve_finalization_reserve(ttl, Some("999999")),
        default_reserve
    );
}

#[test]
fn resolve_finalization_reserve_accepts_valid_override_and_clamps_below_ttl() {
    assert_eq!(
        resolve_finalization_reserve(Duration::from_secs(2), Some("1800")),
        Duration::from_millis(1800)
    );
    // Clamps strictly below ttl when override >= ttl.
    assert_eq!(
        resolve_finalization_reserve(Duration::from_secs(2), Some("2000")),
        Duration::from_millis(1999)
    );
    assert_eq!(
        resolve_finalization_reserve(Duration::from_millis(500), Some("1800")),
        Duration::from_millis(499)
    );
}

#[test]
fn supervision_plan_honors_test_finalization_reserve_env_override() {
    let ttl = Duration::from_secs(2);
    let remaining = Duration::from_millis(1950);

    {
        let mut guard = EnvGuard::new();
        guard.set(AGENT_FINALIZATION_RESERVE_ENV, "1800");
        let (budget, limit, reason, grace) = compute_supervision_plan(ttl, remaining, None);
        assert_eq!(budget, Duration::from_millis(150));
        assert_eq!(limit, ttl);
        assert_eq!(reason, "delegation ttl");
        assert_eq!(grace, Duration::from_millis(900));
        assert!(budget + grace < remaining);
    }

    // Outside the EnvGuard, default formula min(2s, ttl / 4) = 500ms applies.
    let (budget, limit, reason, grace) = compute_supervision_plan(ttl, remaining, None);
    assert_eq!(budget, Duration::from_millis(1450));
    assert_eq!(limit, ttl);
    assert_eq!(reason, "delegation ttl");
    assert_eq!(grace, Duration::from_millis(250));
    assert!(budget + grace < remaining);
}
