use super::*;

#[test]
fn deadline_plan_consumes_startup_time_against_delegation_budget() {
    let plan = deadline_plan(Duration::from_millis(800), Duration::from_millis(500), None);
    assert_eq!(plan.budget, Duration::from_millis(100));
    assert_eq!(plan.limit, Duration::from_millis(800));
    assert_eq!(plan.reason, "delegation ttl");
}

#[test]
fn deadline_plan_requires_timeout_to_fit_remaining_delegation_budget() {
    let ttl = Duration::from_secs(10);
    let remaining = Duration::from_secs(5);
    let delegated = deadline_plan(ttl, remaining, Some(Duration::from_secs(4)));
    assert_eq!(delegated.budget, Duration::from_secs(3));
    assert_eq!(delegated.limit, ttl);
    assert_eq!(delegated.reason, "delegation ttl");

    let timeout = deadline_plan(ttl, remaining, Some(Duration::from_secs(3)));
    assert_eq!(timeout.budget, Duration::from_secs(3));
    assert_eq!(timeout.limit, Duration::from_secs(3));
    assert_eq!(timeout.reason, "timeout");
}
