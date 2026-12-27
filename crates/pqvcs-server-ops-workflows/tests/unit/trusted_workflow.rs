use pqvcs_server_ops_workflows::ci_coordinator::Verdict;

use pqvcs_server_ops_workflows::ci_coordinator::ProviderFailure;
use pqvcs_server_ops_workflows::trusted_workflow::{
    attest_decision, validate, AttestDecision, Job, JobRole, Secret, Validated, Workflow,
    WorkflowError,
};

// Feature: m4-server-core, Property AT-C03/AT-08: signing key never in the candidate job

const ACCT: [u8; 16] = [30; 16];

fn job(name: &str, role: JobRole) -> Job {
    Job {
        name: name.into(),
        role,
        secrets: vec![],
        runs_candidate_code: role == JobRole::Candidate,
        needs: vec![],
        account: None,
    }
}
fn good() -> Workflow {
    let mut attest = job("attest", JobRole::Attester);
    attest.secrets = vec![Secret::SigningKey];
    attest.needs = vec!["test".into()];
    attest.account = Some(ACCT);
    let mut test = job("test", JobRole::Candidate);
    test.secrets = vec![Secret::ProviderToken];
    Workflow {
        jobs: vec![test, attest],
    }
}
fn mutant(f: impl FnOnce(&mut Workflow)) -> Result<Validated, WorkflowError> {
    let mut w = good();
    f(&mut w);
    validate(&w, &[ACCT])
}

#[test]
fn separated_workflow_is_accepted() {
    let v = validate(&good(), &[ACCT]).unwrap();
    assert_eq!(v.attester(), "attest");
}

#[test]
fn each_broken_rule_is_refused_with_the_job_name() {
    use WorkflowError as E;
    let s = |x: &str| x.to_string();
    assert_eq!(
        mutant(|w| w.jobs[0].secrets.push(Secret::SigningKey)),
        Err(E::SigningKeyInCandidate(s("test")))
    );
    assert_eq!(
        mutant(|w| w.jobs[1].runs_candidate_code = true),
        Err(E::AttesterRunsCandidateCode(s("attest")))
    );
    assert_eq!(
        mutant(|w| w.jobs[1].needs.clear()),
        Err(E::AttesterIgnoresCandidate(s("test")))
    );
    assert_eq!(
        mutant(|w| w.jobs[0].needs.push(s("attest"))),
        Err(E::CandidateWaitsOnAttester(s("test")))
    );
    assert_eq!(
        mutant(|w| w.jobs[1].secrets.clear()),
        Err(E::AttesterKey(s("attest")))
    );
    assert_eq!(
        mutant(|w| w.jobs[1].account = Some([1; 16])),
        Err(E::AttesterNotEnrolled(s("attest")))
    );
    assert_eq!(
        mutant(|w| w.jobs[1].account = None),
        Err(E::AttesterNotEnrolled(s("attest")))
    );
    assert_eq!(mutant(|w| w.jobs.truncate(1)), Err(E::AttesterCount(0)));
    assert_eq!(
        mutant(|w| w.jobs = vec![w.jobs[1].clone()]),
        Err(E::NoCandidate)
    );
    assert_eq!(
        mutant(|w| w.jobs[1].name = s("test")),
        Err(E::DuplicateJob(s("test")))
    );
}

#[test]
fn provider_failures_are_not_attested() {
    let v = validate(&good(), &[ACCT]).unwrap();
    for ok in [Verdict::Passed, Verdict::CodeFailed, Verdict::Skipped] {
        assert_eq!(attest_decision(&v, ok), AttestDecision::Sign);
    }
    let bad = Verdict::ProviderFailed(ProviderFailure::TimedOut);
    assert_eq!(attest_decision(&v, bad), AttestDecision::Withhold);
}
