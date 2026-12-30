use std::time::{Duration, Instant};

use super::checks::{
    poll_stack_until_settled, poll_until_settled, resolve_watch_duration, resolve_watch_timings,
    PrChecksArgs, DEFAULT_MAX_LOG_BYTES, WATCH_INTERVAL_ENV, WATCH_TIMEOUT_ENV,
};
use super::checks_watch::watch_checks_loop;
use super::ForgeOverrideArgs;
use crate::env::EnvGuard;
use crate::forge::CheckStatus;

fn watch_args(interval: u64, timeout: u64) -> PrChecksArgs {
    PrChecksArgs {
        number: Some(42),
        stack: false,
        base: None,
        watch: true,
        interval,
        timeout,
        fail_fast: false,
        required: false,
        failed_logs: false,
        max_log_bytes: DEFAULT_MAX_LOG_BYTES,
        overrides: ForgeOverrideArgs::default(),
    }
}

fn check(name: &str, bucket: &str) -> CheckStatus {
    CheckStatus {
        name: name.to_owned(),
        state: bucket.to_ascii_uppercase(),
        bucket: bucket.to_owned(),
        url: String::new(),
        job_id: None,
        run_id: None,
        required: Some(true),
    }
}

#[test]
fn watches_until_pending_checks_pass() {
    let mut responses = vec![
        vec![check("lint", "pass"), check("test", "pending")],
        vec![check("lint", "pass"), check("test", "pass")],
    ]
    .into_iter();
    let mut slept = Vec::new();
    let mut updates = 0usize;
    let res = watch_checks_loop(
        || Ok(responses.next().unwrap_or_default()),
        |d| slept.push(d),
        |_, _| updates += 1,
        Duration::from_secs(5),
        false,
    )
    .unwrap();
    assert_eq!(res.polls, 2);
    assert!(!res.failed);
    assert!(!res.stopped_early);
    assert_eq!(slept, vec![Duration::from_secs(5)]);
    assert_eq!(updates, 2);
}

#[test]
fn fail_fast_stops_immediately_on_first_failure() {
    let mut responses = vec![
        vec![check("lint", "fail"), check("test", "pending")],
        vec![check("lint", "fail"), check("test", "pass")],
    ]
    .into_iter();
    let mut slept = 0usize;
    let res = watch_checks_loop(
        || Ok(responses.next().unwrap_or_default()),
        |_| slept += 1,
        |_, _| {},
        Duration::from_secs(5),
        true,
    )
    .unwrap();
    assert_eq!(res.polls, 1);
    assert!(res.failed);
    assert!(res.stopped_early);
    assert_eq!(slept, 0);
}

#[test]
fn resolve_watch_duration_handles_valid_unset_and_invalid_overrides() {
    assert_eq!(resolve_watch_duration(10, None), Duration::from_secs(10));
    assert_eq!(
        resolve_watch_duration(10, Some("15")),
        Duration::from_millis(15)
    );
    assert_eq!(
        resolve_watch_duration(10, Some("")),
        Duration::from_secs(10)
    );
    assert_eq!(
        resolve_watch_duration(10, Some("0")),
        Duration::from_secs(10)
    );
    assert_eq!(
        resolve_watch_duration(10, Some("-5")),
        Duration::from_secs(10)
    );
    assert_eq!(
        resolve_watch_duration(10, Some("not-a-number")),
        Duration::from_secs(10)
    );
}

#[test]
fn resolve_watch_timings_reads_thread_local_env_overrides() {
    let args = watch_args(10, 120);
    let mut guard = EnvGuard::new();
    guard.remove(WATCH_INTERVAL_ENV);
    guard.remove(WATCH_TIMEOUT_ENV);
    assert_eq!(
        resolve_watch_timings(&args),
        (Duration::from_secs(10), Duration::from_secs(120))
    );

    guard.set(WATCH_INTERVAL_ENV, "10");
    guard.set(WATCH_TIMEOUT_ENV, "25");
    assert_eq!(
        resolve_watch_timings(&args),
        (Duration::from_millis(10), Duration::from_millis(25))
    );

    guard.set(WATCH_INTERVAL_ENV, "0");
    guard.set(WATCH_TIMEOUT_ENV, "invalid");
    assert_eq!(
        resolve_watch_timings(&args),
        (Duration::from_secs(10), Duration::from_secs(120))
    );
}

#[test]
fn poll_until_settled_honors_millisecond_interval_and_timeout_overrides() {
    let args = watch_args(10, 60);
    let mut guard = EnvGuard::new();
    guard.set(WATCH_INTERVAL_ENV, "5");
    guard.remove(WATCH_TIMEOUT_ENV);

    let mut responses = vec![
        vec![check("ci/test", "pending")],
        vec![check("ci/test", "pass")],
    ]
    .into_iter();
    let start = Instant::now();
    let (items, outcome) =
        poll_until_settled(&args, || Ok(responses.next().unwrap_or_default())).unwrap();
    assert!(outcome.watched);
    assert!(!outcome.timed_out);
    assert_eq!(outcome.polls, 2);
    assert_eq!(items.len(), 1);
    assert_eq!(items[0].bucket, "pass");
    assert!(start.elapsed() < Duration::from_secs(1));

    guard.set(WATCH_TIMEOUT_ENV, "20");
    let start = Instant::now();
    let (_, timeout_outcome) =
        poll_until_settled(&args, || Ok(vec![check("ci/test", "pending")])).unwrap();
    assert!(timeout_outcome.watched);
    assert!(timeout_outcome.timed_out);
    assert!(timeout_outcome.polls >= 2);
    assert!(start.elapsed() < Duration::from_secs(1));
}

#[test]
fn poll_stack_until_settled_honors_millisecond_interval_and_timeout_overrides() {
    let args = watch_args(10, 60);
    let mut guard = EnvGuard::new();
    guard.set(WATCH_INTERVAL_ENV, "5");
    guard.remove(WATCH_TIMEOUT_ENV);

    let mut responses = vec![
        vec![
            vec![check("ci/base", "pass")],
            vec![check("ci/top", "pending")],
        ],
        vec![
            vec![check("ci/base", "pass")],
            vec![check("ci/top", "pass")],
        ],
    ]
    .into_iter();
    let start = Instant::now();
    let (stack_items, outcome) =
        poll_stack_until_settled(&args, || Ok(responses.next().unwrap_or_default())).unwrap();
    assert!(outcome.watched);
    assert!(!outcome.timed_out);
    assert_eq!(outcome.polls, 2);
    assert_eq!(stack_items.len(), 2);
    assert_eq!(stack_items[1][0].bucket, "pass");
    assert!(start.elapsed() < Duration::from_secs(1));

    guard.set(WATCH_TIMEOUT_ENV, "20");
    let start = Instant::now();
    let (_, timeout_outcome) = poll_stack_until_settled(&args, || {
        Ok(vec![
            vec![check("ci/base", "pass")],
            vec![check("ci/top", "pending")],
        ])
    })
    .unwrap();
    assert!(timeout_outcome.watched);
    assert!(timeout_outcome.timed_out);
    assert!(timeout_outcome.polls >= 2);
    assert!(start.elapsed() < Duration::from_secs(1));
}
