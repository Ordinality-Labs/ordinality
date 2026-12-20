//! Logical time interval types.
//!
//! The wire and server core crates never read a wall clock. Values here are
//! evidence carried by signed objects or logical scheduler input; constructors
//! only validate ordering and integer bounds.

use crate::error::{DomainError, RefusalReason};

/// An inclusive millisecond interval, in whatever time basis the evidence
/// type declares. It is data, not a clock reading.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TimeIntervalMs {
    start_ms: u64,
    end_ms: u64,
}

impl TimeIntervalMs {
    /// Constructs an inclusive interval. The start must not be after the end.
    pub fn new(start_ms: u64, end_ms: u64) -> Result<Self, DomainError> {
        if start_ms > end_ms {
            Err(DomainError::refused(RefusalReason::MalformedInput))
        } else {
            Ok(Self { start_ms, end_ms })
        }
    }

    /// Inclusive interval start.
    pub const fn start_ms(self) -> u64 {
        self.start_ms
    }

    /// Inclusive interval end.
    pub const fn end_ms(self) -> u64 {
        self.end_ms
    }

    /// End minus start. This is the elapsed span, not an inclusive count.
    pub const fn span_ms(self) -> u64 {
        self.end_ms.saturating_sub(self.start_ms)
    }
}
