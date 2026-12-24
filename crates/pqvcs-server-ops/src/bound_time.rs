//! Bound domain/log/time: ordered sample brackets and window containment.
//!
//! The admission interval `I=[L,U]` comes from the predecessor and closing
//! claims of a group, never from a wall clock read here. A time-limited right
//! with window `[a,b]` authorizes only when the whole interval lies inside it:
//! `a<=L` and `U<b` for v2 (half-open), `a<=L` and `U<=b` for historical v1
//! (inclusive). A wholly outside interval refuses; overlap is
//! [`Containment::Indeterminate`] and never commits. Missing, reversed or
//! overflowing bounds fail closed. A rollback suspends timed writes.

use std::fmt;

use pqvcs_server_foundation::time::TimeIntervalMs;

/// Milliseconds per second, for checked seconds conversion.
pub const MS_PER_SECOND: u64 = 1000;

/// Why a bound-time check failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum BoundTimeError {
    /// A bound is missing.
    MissingBound,
    /// Bounds are reversed (start after end) or an empty v2 window.
    ReversedBound,
    /// A bound or conversion overflowed `u64`.
    Overflow,
    /// A claimed stamp is below its recovered or predecessor stamp.
    Rollback,
    /// A stamp lies outside its predecessor/closing bracket.
    OutsideBracket,
    /// The interval is wholly before the window.
    BeforeWindow,
    /// The interval is wholly after the window.
    AfterWindow,
    /// The interval overlaps a window edge; nothing may commit.
    TimeIndeterminate,
}

impl BoundTimeError {
    /// Stable machine-readable code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingBound => "ERR_TIME_MISSING_BOUND",
            Self::ReversedBound => "ERR_TIME_REVERSED_BOUND",
            Self::Overflow => "ERR_TIME_OVERFLOW",
            Self::Rollback => "ERR_TIME_ROLLBACK",
            Self::OutsideBracket => "ERR_TIME_OUTSIDE_BRACKET",
            Self::BeforeWindow => "ERR_TIME_BEFORE_WINDOW",
            Self::AfterWindow => "ERR_TIME_AFTER_WINDOW",
            Self::TimeIndeterminate => "TIME_INDETERMINATE",
        }
    }
}

impl fmt::Display for BoundTimeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

impl std::error::Error for BoundTimeError {}

/// Which end-of-window rule applies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowRule {
    /// v2: valid for `a <= t < b`.
    HalfOpenV2,
    /// Historical M1 v1: valid for `a <= t <= b`.
    LegacyInclusive,
}

/// A validated validity window with its end rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Window {
    not_before_ms: u64,
    not_after_ms: u64,
    rule: WindowRule,
}

/// Result of testing an interval against a window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Containment {
    /// The whole interval is inside the window.
    Contained,
    /// The whole interval is before the window.
    Before,
    /// The whole interval is at or after the window end.
    After,
    /// The interval overlaps a window edge.
    Indeterminate,
}

impl Window {
    /// Builds a window. v2 needs `a < b`; legacy needs `a <= b`.
    pub fn new(
        not_before_ms: Option<u64>,
        not_after_ms: Option<u64>,
        rule: WindowRule,
    ) -> Result<Self, BoundTimeError> {
        let a = not_before_ms.ok_or(BoundTimeError::MissingBound)?;
        let b = not_after_ms.ok_or(BoundTimeError::MissingBound)?;
        let ok = match rule {
            WindowRule::HalfOpenV2 => a < b,
            WindowRule::LegacyInclusive => a <= b,
        };
        if ok {
            Ok(Self {
                not_before_ms: a,
                not_after_ms: b,
                rule,
            })
        } else {
            Err(BoundTimeError::ReversedBound)
        }
    }

    /// Classifies `interval` against this window.
    pub fn classify(&self, interval: TimeIntervalMs) -> Containment {
        let (l, u) = (interval.start_ms(), interval.end_ms());
        let (a, b) = (self.not_before_ms, self.not_after_ms);
        let (inside_end, past_end) = match self.rule {
            WindowRule::HalfOpenV2 => (u < b, l >= b),
            WindowRule::LegacyInclusive => (u <= b, l > b),
        };
        if a <= l && inside_end {
            Containment::Contained
        } else if u < a {
            Containment::Before
        } else if past_end {
            Containment::After
        } else {
            Containment::Indeterminate
        }
    }

    /// Succeeds only when the whole interval is inside the window.
    pub fn require(&self, interval: TimeIntervalMs) -> Result<(), BoundTimeError> {
        match self.classify(interval) {
            Containment::Contained => Ok(()),
            Containment::Before => Err(BoundTimeError::BeforeWindow),
            Containment::After => Err(BoundTimeError::AfterWindow),
            Containment::Indeterminate => Err(BoundTimeError::TimeIndeterminate),
        }
    }
}

/// Builds `I=[L,U]` from the predecessor and closing claims. The closing
/// claim may equal the predecessor; going backwards is a rollback.
pub fn bracket(predecessor_ms: u64, closing_ms: u64) -> Result<TimeIntervalMs, BoundTimeError> {
    if closing_ms < predecessor_ms {
        return Err(BoundTimeError::Rollback);
    }
    TimeIntervalMs::new(predecessor_ms, closing_ms).map_err(|_| BoundTimeError::ReversedBound)
}

/// Widens an interval by a configured uncertainty on both sides. The lower
/// end saturates at zero (never below the epoch); the upper end is checked.
pub fn widen(
    interval: TimeIntervalMs,
    uncertainty_ms: u64,
) -> Result<TimeIntervalMs, BoundTimeError> {
    let lo = interval.start_ms().saturating_sub(uncertainty_ms);
    let hi = interval
        .end_ms()
        .checked_add(uncertainty_ms)
        .ok_or(BoundTimeError::Overflow)?;
    TimeIntervalMs::new(lo, hi).map_err(|_| BoundTimeError::ReversedBound)
}

/// Converts seconds to milliseconds without wrap.
pub fn seconds_to_ms(seconds: u64) -> Result<u64, BoundTimeError> {
    seconds
        .checked_mul(MS_PER_SECOND)
        .ok_or(BoundTimeError::Overflow)
}

/// Rejects a sample whose lower bound is below the recovered durable stamp.
/// An equal stamp is allowed.
pub fn check_no_rollback(recovered_last_ms: u64, sample_lo_ms: u64) -> Result<(), BoundTimeError> {
    if sample_lo_ms < recovered_last_ms {
        Err(BoundTimeError::Rollback)
    } else {
        Ok(())
    }
}

/// Checks one batch: entry stamps do not decrease in log order, each lies
/// between `predecessor_ms` and `closing_ms` inclusive, and the closing
/// claim does not precede the predecessor.
pub fn check_batch_stamps(
    predecessor_ms: u64,
    entry_stamps_ms: &[u64],
    closing_ms: u64,
) -> Result<TimeIntervalMs, BoundTimeError> {
    let interval = bracket(predecessor_ms, closing_ms)?;
    let mut last = predecessor_ms;
    for &stamp in entry_stamps_ms {
        if stamp < last {
            return Err(BoundTimeError::Rollback);
        }
        if stamp > closing_ms {
            return Err(BoundTimeError::OutsideBracket);
        }
        last = stamp;
    }
    Ok(interval)
}
