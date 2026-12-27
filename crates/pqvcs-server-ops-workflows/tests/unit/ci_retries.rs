use pqvcs_server_foundation::rec_codec::TypedId;
use pqvcs_server_ops_workflows::ci_coordinator::Verdict;

use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_ops_workflows::ci_coordinator::ProviderFailure;
use pqvcs_server_ops_workflows::ci_retries::{
    RetryDecision, RetryError, RetryPolicy, RetryTracker,
};

// Feature: m4-server-core, Property AT-C03/AT-08: bounded retries on one request digest

fn id(fill: u8) -> TypedId {
    TypedId {
        alg: HashAlg::Sha384,
        digest: vec![fill; 48],
    }
}
fn tracker(max_retries: u32) -> RetryTracker {
    RetryTracker::new(
        id(1),
        RetryPolicy {
            max_retries,
            base_ms: 100,
            cap_ms: 500,
        },
    )
}
const FAIL: Verdict = Verdict::ProviderFailed(ProviderFailure::Unavailable);

#[test]
fn backoff_doubles_to_the_cap_then_gives_up() {
    let mut t = tracker(4);
    let got: Vec<_> = (0..5)
        .map(|_| t.on_verdict(&id(1), FAIL).unwrap())
        .collect();
    let want = [100, 200, 400, 500].map(|after_ms| RetryDecision::Retry { after_ms });
    assert_eq!(got[..4], want);
    assert_eq!(got[4], RetryDecision::GiveUp);
    assert_eq!(t.retries(), 4);
    assert_eq!(t.delay_ms(200), 500);
}

#[test]
fn only_provider_failures_retry() {
    let mut t = tracker(3);
    for v in [Verdict::Passed, Verdict::CodeFailed, Verdict::Skipped] {
        assert_eq!(t.on_verdict(&id(1), v), Ok(RetryDecision::Final));
    }
    assert_eq!(t.retries(), 0);
}

#[test]
fn a_result_for_a_changed_request_never_substitutes() {
    let mut t = tracker(3);
    assert_eq!(
        t.on_verdict(&id(2), Verdict::Passed),
        Err(RetryError::RequestChanged)
    );
    assert_eq!(t.on_verdict(&id(2), FAIL), Err(RetryError::RequestChanged));
    assert_eq!(t.retries(), 0);
    assert_eq!(t.check_request(&id(1)), Ok(()));
    assert_eq!(t.check_request(&id(2)), Err(RetryError::RequestChanged));
}
