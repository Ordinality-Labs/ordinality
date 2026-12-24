//! CI coordinator (task 5.3, requirement 11.4).
//!
//! Binds one provider run and its toolchain to the exact `checkstmt/v1` result
//! for one request, and keeps a provider failure (the run did not complete)
//! apart from a code failure (the run completed and the candidate failed).
//!
//! The coordinator is a pure value: [`Coordinator::bind`] changes nothing when
//! it refuses. Signature checks on the statement belong to admission
//! ([`CheckStatement::admit`]); this module checks identity and freshness.

use std::collections::BTreeMap;

use crate::check_stmt::{CheckStatement, Expected, Outcome};
use pqvcs_server_foundation::rec_codec::{RecordError, TypedId};

/// Why a provider run produced no result for the candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum ProviderFailure {
    /// The provider was unreachable or refused the job.
    Unavailable,
    /// The provider run timed out.
    TimedOut,
    /// The runner could not complete the check (statement outcome `error`).
    RunnerError,
}

/// What the provider reported for one run.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum ProviderReport {
    /// The run ended without a statement.
    Failed(ProviderFailure),
    /// The run ended with a signed statement.
    Statement(Box<CheckStatement>),
}

/// The provider's identity for one run and the toolchain it actually used.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct ProviderRun {
    /// Provider-assigned run ID.
    pub run_id: Vec<u8>,
    /// Toolchain the provider observed for this run.
    pub toolchain: TypedId,
}

/// One request: its digest and the inputs a result must cover.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Request {
    /// Digest of the whole request.
    pub digest: TypedId,
    /// The eight inputs a result must match.
    pub expected: Expected,
}

/// Result of a bound run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Verdict {
    /// Fresh pass by an enrolled runner.
    Passed,
    /// The run completed and the candidate failed.
    CodeFailed,
    /// The run completed and the check was skipped; never a pass.
    Skipped,
    /// No result for the candidate; the provider is at fault.
    ProviderFailed(ProviderFailure),
}

/// A refused binding.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum CoordinatorError {
    /// The run is already bound to another request.
    RunRebound,
    /// The statement's toolchain is not the toolchain the provider observed.
    ToolchainMismatch,
    /// The statement's runner is not enrolled.
    Runner(RecordError),
    /// The statement does not cover the request's inputs.
    Stale(RecordError),
}

/// Run-to-request bindings; each run belongs to exactly one request.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Coordinator {
    runs: BTreeMap<Vec<u8>, TypedId>,
}

impl Coordinator {
    /// An empty coordinator.
    #[doc(hidden)]
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds `report` from `run` to `request` and returns the verdict.
    ///
    /// A provider failure binds the run and returns `ProviderFailed`. A statement
    /// must name the run's toolchain, an enrolled runner and exactly the request's
    /// inputs. Nothing is recorded when this returns an error.
    #[doc(hidden)]
    pub fn bind(
        &mut self,
        request: &Request,
        run: &ProviderRun,
        report: &ProviderReport,
        enrolled: &[[u8; 16]],
    ) -> Result<Verdict, CoordinatorError> {
        if let Some(bound) = self.runs.get(&run.run_id) {
            if *bound != request.digest {
                return Err(CoordinatorError::RunRebound);
            }
        }
        let verdict = match report {
            ProviderReport::Failed(why) => Verdict::ProviderFailed(*why),
            ProviderReport::Statement(s) => {
                if s.inputs.toolchain != run.toolchain {
                    return Err(CoordinatorError::ToolchainMismatch);
                }
                s.check_runner(enrolled).map_err(CoordinatorError::Runner)?;
                s.check_fresh(&request.expected)
                    .map_err(CoordinatorError::Stale)?;
                match s.outcome {
                    Outcome::Pass => Verdict::Passed,
                    Outcome::Fail => Verdict::CodeFailed,
                    Outcome::Skipped => Verdict::Skipped,
                    Outcome::Error => Verdict::ProviderFailed(ProviderFailure::RunnerError),
                }
            }
        };
        self.runs.insert(run.run_id.clone(), request.digest.clone());
        Ok(verdict)
    }

    /// The request a run is bound to, if any.
    #[doc(hidden)]
    pub fn request_of(&self, run_id: &[u8]) -> Option<&TypedId> {
        self.runs.get(run_id)
    }
}
