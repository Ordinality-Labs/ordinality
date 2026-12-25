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
#[doc(hidden)]
pub struct RetryPolicy {
    /// Retries allowed after the first attempt.
    pub max_retries: u32,
    /// Delay before the first retry, in milliseconds.
    pub base_ms: u64,
    /// Largest delay, in milliseconds.
    pub cap_ms: u64,
}

/// What to do after a verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum RetryDecision {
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
#[doc(hidden)]
pub enum RetryError {
    /// The verdict is for a different request than the one being retried.
    RequestChanged,
}

/// Retry state for one request.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct RetryTracker {
    request: TypedId,
    policy: RetryPolicy,
    retries: u32,
}

impl RetryTracker {
    /// Starts tracking `request`.
    #[doc(hidden)]
    pub fn new(request: TypedId, policy: RetryPolicy) -> Self {
        Self {
            request,
            policy,
            retries: 0,
        }
    }

    /// Retries used so far.
    #[doc(hidden)]
    pub fn retries(&self) -> u32 {
        self.retries
    }

    /// Backoff before retry number `n` (0-based): `base << n`, capped. Overflow
    /// saturates at the cap.
    #[doc(hidden)]
    pub fn delay_ms(&self, n: u32) -> u64 {
        let scaled = 1u64
            .checked_shl(n)
            .and_then(|f| self.policy.base_ms.checked_mul(f))
            .unwrap_or(u64::MAX);
        scaled.min(self.policy.cap_ms)
    }

    /// Records `verdict` for `request` and decides. A verdict for another
    /// request is refused and changes nothing.
    #[doc(hidden)]
    pub fn on_verdict(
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
    #[doc(hidden)]
    pub fn check_request(&self, request: &TypedId) -> Result<(), RetryError> {
        if *request == self.request {
            Ok(())
        } else {
            Err(RetryError::RequestChanged)
        }
    }
}
