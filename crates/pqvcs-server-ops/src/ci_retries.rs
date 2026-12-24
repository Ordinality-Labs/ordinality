//! CI retries (task 5.5, requirement 11.4).
//!
//! A provider failure may be retried with bounded exponential backoff, always
//! for the same request digest. A code failure is never retried, and a result
//! for a different request digest never stands in for the current one, however
//! late it arrives.

use crate::ci_coordinator::Verdict;
use pqvcs_server_foundation::rec_codec::TypedId;

/// Retry bounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RetryPolicy {
    /// Retries allowed after the first attempt.
    pub max_retries: u32,
    /// Delay before the first retry, in milliseconds.
    pub base_ms: u64,
    /// Largest delay, in milliseconds.
    pub cap_ms: u64,
}

/// What to do after a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryDecision {
    /// Run again for the same request after this delay.
    Retry {
        /// Delay in milliseconds.
        after_ms: u64,
    },
    /// The retry budget is spent; report the provider failure.
    GiveUp,
    /// The verdict is final; nothing to retry.
    Final,
}

/// A refused retry step.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RetryError {
    /// The verdict is for a different request than the one being retried.
    RequestChanged,
}

/// Retry state for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RetryTracker {
    request: TypedId,
    policy: RetryPolicy,
    retries: u32,
}

impl RetryTracker {
    /// Starts tracking `request`.
    pub(crate) fn new(request: TypedId, policy: RetryPolicy) -> Self {
        Self {
            request,
            policy,
            retries: 0,
        }
    }

    /// Retries used so far.
    pub(crate) fn retries(&self) -> u32 {
        self.retries
    }

    /// Backoff before retry number `n` (0-based): `base << n`, capped. Overflow
    /// saturates at the cap.
    pub(crate) fn delay_ms(&self, n: u32) -> u64 {
        let scaled = 1u64
            .checked_shl(n)
            .and_then(|f| self.policy.base_ms.checked_mul(f))
            .unwrap_or(u64::MAX);
        scaled.min(self.policy.cap_ms)
    }

    /// Records `verdict` for `request` and decides. A verdict for another
    /// request is refused and changes nothing.
    pub(crate) fn on_verdict(
        &mut self,
        request: &TypedId,
        verdict: Verdict,
    ) -> Result<RetryDecision, RetryError> {
        self.check_request(request)?;
        if !matches!(verdict, Verdict::ProviderFailed(_)) {
            return Ok(RetryDecision::Final);
        }
        if self.retries >= self.policy.max_retries {
            return Ok(RetryDecision::GiveUp);
        }
        let after_ms = self.delay_ms(self.retries);
        self.retries = self.retries.saturating_add(1);
        Ok(RetryDecision::Retry { after_ms })
    }

    /// A late result counts only when it is for the request being tracked.
    pub(crate) fn check_request(&self, request: &TypedId) -> Result<(), RetryError> {
        if *request == self.request {
            Ok(())
        } else {
            Err(RetryError::RequestChanged)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_coordinator::ProviderFailure;

    // Feature: m4-server-core, Property AT-C03/AT-08: bounded retries on one request digest

    fn tracker(max_retries: u32) -> RetryTracker {
        RetryTracker::new(
            TypedId::sha384_filled(1),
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
            .map(|_| t.on_verdict(&TypedId::sha384_filled(1), FAIL).unwrap())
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
            assert_eq!(
                t.on_verdict(&TypedId::sha384_filled(1), v),
                Ok(RetryDecision::Final)
            );
        }
        assert_eq!(t.retries(), 0);
    }

    #[test]
    fn a_result_for_a_changed_request_never_substitutes() {
        let mut t = tracker(3);
        assert_eq!(
            t.on_verdict(&TypedId::sha384_filled(2), Verdict::Passed),
            Err(RetryError::RequestChanged)
        );
        assert_eq!(
            t.on_verdict(&TypedId::sha384_filled(2), FAIL),
            Err(RetryError::RequestChanged)
        );
        assert_eq!(t.retries(), 0);
        assert_eq!(t.check_request(&TypedId::sha384_filled(1)), Ok(()));
        assert_eq!(
            t.check_request(&TypedId::sha384_filled(2)),
            Err(RetryError::RequestChanged)
        );
    }
}
