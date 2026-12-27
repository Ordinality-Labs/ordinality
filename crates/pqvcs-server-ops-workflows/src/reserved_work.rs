//! Reserved `workspace/v1` and `workattempt/v1` capability tags.
//!
//! M4 reserves these names without authoritative emission, admission or
//! execution. The only operations here recognise the exact spelling and refuse
//! everything else. Neither refusal touches durable state: the functions take
//! no state and return only a [`RefusalReason`].
//!
//! Before activation, separate full byte tables, reference vectors and review
//! are required (task 1.46, AT-13/AT-C11).

use pqvcs_server_error::error::RefusalReason;

/// A reserved hash-transition capability family.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[doc(hidden)]
pub enum ReservedWorkFamily {
    /// `workspace/v1`.
    WorkspaceV1,
    /// `workattempt/v1`.
    WorkAttemptV1,
}

impl ReservedWorkFamily {
    /// Every reserved family, in registry order.
    #[doc(hidden)]
    pub const ALL: [Self; 2] = [Self::WorkspaceV1, Self::WorkAttemptV1];

    /// The exact registered spelling.
    #[doc(hidden)]
    pub const fn tag(self) -> &'static str {
        match self {
            Self::WorkspaceV1 => "workspace/v1",
            Self::WorkAttemptV1 => "workattempt/v1",
        }
    }

    /// Recognise an exact reserved spelling. Case, whitespace, version and
    /// prefix variants are all rejected with [`RefusalReason::MalformedInput`].
    #[doc(hidden)]
    pub fn parse(text: &str) -> Result<Self, RefusalReason> {
        crate::reserved::parse_reserved_tag(&Self::ALL, Self::tag, text)
    }

    /// Emission is never available from the core.
    #[doc(hidden)]
    pub fn emit(self) -> Result<Vec<u8>, RefusalReason> {
        Err(RefusalReason::CapabilityUnavailable)
    }

    /// Authoritative admission is never available in M4. The payload is not
    /// inspected, so no byte pattern can be admitted.
    #[doc(hidden)]
    pub fn admit(self, _payload: &[u8]) -> Result<(), RefusalReason> {
        Err(RefusalReason::CapabilityUnavailable)
    }
}
