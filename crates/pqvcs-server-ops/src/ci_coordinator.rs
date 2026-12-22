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
pub enum ProviderFailure {
    /// The provider was unreachable or refused the job.
    Unavailable,
    /// The provider run timed out.
    TimedOut,
    /// The provider or an operator cancelled the run.
    Cancelled,
    /// The runner could not complete the check (statement outcome `error`).
    RunnerError,
}

/// What the provider reported for one run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProviderReport {
    /// The run ended without a statement.
    Failed(ProviderFailure),
    /// The run ended with a signed statement.
    Statement(Box<CheckStatement>),
}

/// The provider's identity for one run and the toolchain it actually used.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProviderRun {
    /// Provider-assigned run ID.
    pub run_id: Vec<u8>,
    /// Toolchain the provider observed for this run.
    pub toolchain: TypedId,
}

/// One request: its digest and the inputs a result must cover.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    /// Digest of the whole request.
    pub digest: TypedId,
    /// The eight inputs a result must match.
    pub expected: Expected,
}

/// Result of a bound run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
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
pub struct Coordinator {
    runs: BTreeMap<Vec<u8>, TypedId>,
}

impl Coordinator {
    /// An empty coordinator.
    pub fn new() -> Self {
        Self::default()
    }

    /// Binds `report` from `run` to `request` and returns the verdict.
    ///
    /// A provider failure binds the run and returns `ProviderFailed`. A statement
    /// must name the run's toolchain, an enrolled runner and exactly the request's
    /// inputs. Nothing is recorded when this returns an error.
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
    pub fn request_of(&self, run_id: &[u8]) -> Option<&TypedId> {
        self.runs.get(run_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::check_stmt::TAG;
    use pqvcs_server_foundation::rec_codec::RecordErrorKind;
    use pqvcs_wire_test_support::rec_codec as e;

    // Feature: m4-server-core, Property AT-C03/AT-08: CI evidence is bound to run, toolchain and inputs

    fn statement(
        outcome: u64,
        runner: u8,
        toolchain_fill: u8,
        candidate_fill: u8,
    ) -> CheckStatement {
        let mut v = vec![TAG.to_vec(), e::sh_strict(), e::ctx(2)];
        v.push(e::id384(candidate_fill));
        for fill in [2, 3, 4, 5] {
            v.push(e::id384(fill));
        }
        v.push(e::id384(toolchain_fill));
        v.push(e::id384(7));
        v.push(e::id384(8));
        v.extend([e::d(runner), e::u(outcome), e::u(100), e::u(200)]);
        CheckStatement::decode(&v.concat()).unwrap()
    }
    fn request() -> Request {
        Request {
            digest: statement(1, 30, 6, 1).inputs.candidate,
            expected: statement(1, 30, 6, 1).inputs,
        }
    }
    fn run(toolchain_fill: u8) -> ProviderRun {
        ProviderRun {
            run_id: b"run-1".to_vec(),
            toolchain: statement(1, 30, toolchain_fill, 1).inputs.toolchain,
        }
    }
    const ENROLLED: [[u8; 16]; 1] = [[30; 16]];

    fn bind(s: CheckStatement) -> Result<Verdict, CoordinatorError> {
        Coordinator::new().bind(
            &request(),
            &run(6),
            &ProviderReport::Statement(Box::new(s)),
            &ENROLLED,
        )
    }

    #[test]
    fn pass_and_code_failure_are_distinct_from_provider_failure() {
        assert_eq!(bind(statement(1, 30, 6, 1)), Ok(Verdict::Passed));
        assert_eq!(bind(statement(2, 30, 6, 1)), Ok(Verdict::CodeFailed));
        assert_eq!(bind(statement(4, 30, 6, 1)), Ok(Verdict::Skipped));
        assert_eq!(
            bind(statement(3, 30, 6, 1)),
            Ok(Verdict::ProviderFailed(ProviderFailure::RunnerError))
        );
        let mut c = Coordinator::new();
        let r = c.bind(
            &request(),
            &run(6),
            &ProviderReport::Failed(ProviderFailure::TimedOut),
            &ENROLLED,
        );
        assert_eq!(r, Ok(Verdict::ProviderFailed(ProviderFailure::TimedOut)));
    }

    #[test]
    fn toolchain_runner_and_inputs_are_checked_with_exact_errors() {
        assert_eq!(
            bind(statement(1, 30, 9, 1)),
            Err(CoordinatorError::ToolchainMismatch)
        );
        let Err(CoordinatorError::Runner(r)) = bind(statement(1, 31, 6, 1)) else {
            panic!("expected runner refusal");
        };
        assert_eq!(r.kind, RecordErrorKind::NotEnabled);
        let Err(CoordinatorError::Stale(s)) = bind(statement(1, 30, 6, 9)) else {
            panic!("expected stale refusal");
        };
        assert_eq!(s.kind, RecordErrorKind::ScopeMismatch);
    }

    #[test]
    fn a_run_binds_to_one_request_and_a_refusal_records_nothing() {
        let mut c = Coordinator::new();
        let ok = ProviderReport::Statement(Box::new(statement(1, 30, 6, 1)));
        assert_eq!(
            c.bind(&request(), &run(6), &ok, &ENROLLED),
            Ok(Verdict::Passed)
        );
        let mut other = request();
        other.digest = statement(1, 30, 6, 9).inputs.candidate;
        assert_eq!(
            c.bind(&other, &run(6), &ok, &ENROLLED),
            Err(CoordinatorError::RunRebound)
        );
        assert_eq!(c.request_of(b"run-1"), Some(&request().digest));
        let mut fresh = Coordinator::new();
        let bad = ProviderReport::Statement(Box::new(statement(1, 30, 9, 1)));
        assert!(fresh.bind(&request(), &run(6), &bad, &ENROLLED).is_err());
        assert_eq!(fresh.request_of(b"run-1"), None);
    }
}
