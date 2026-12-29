use std::time::Duration;

use super::checks_watch::watch_checks_loop;
use crate::forge::CheckStatus;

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
