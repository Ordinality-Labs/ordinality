//! User-facing diagnostic formatting for agent delegation errors.

use pqvcs_kernel::error::DelegationError;

use super::CliDiagnostic;

pub(super) fn format_delegation_diagnostic(error: &DelegationError) -> CliDiagnostic {
    match error {
        DelegationError::NotCovered { reason } => CliDiagnostic::with_hint(
            format!("agent delegation does not authorize this action ({reason})"),
            "start a new 'ord agent -- <command>' session with a policy that covers this action",
        ),
        DelegationError::OutsideWindow => CliDiagnostic::with_hint(
            "the agent delegation is outside its valid time window",
            "start a new 'ord agent -- <command>' run with a fresh delegation window",
        ),
        DelegationError::TooLong => CliDiagnostic::with_hint(
            "agent delegation duration exceeds the 7-day maximum",
            "retry with a shorter '--hours' duration (at most 168 hours)",
        ),
        DelegationError::BadSignature => CliDiagnostic::with_hint(
            "agent delegation signature is not valid for the delegating device key",
            "run 'ord agent list' and 'ord verify' to check the run's delegation",
        ),
        DelegationError::Missing => CliDiagnostic::with_hint(
            "required agent delegation record is missing",
            "run 'ord agent list' or start a new 'ord agent -- <command>' session",
        ),
    }
}
