use pqvcs_server_ops_workflows::check_stmt::CheckStatement;

use pqvcs_server_foundation::rec_codec::RecordErrorKind;
use pqvcs_server_ops_workflows::check_stmt::TAG;
use pqvcs_server_ops_workflows::ci_coordinator::{
    Coordinator, CoordinatorError, ProviderFailure, ProviderReport, ProviderRun, Request, Verdict,
};
use pqvcs_wire_test_support::rec_codec as e;

// Feature: m4-server-core, Property AT-C03/AT-08: CI evidence is bound to run, toolchain and inputs

fn statement(outcome: u64, runner: u8, toolchain_fill: u8, candidate_fill: u8) -> CheckStatement {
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
