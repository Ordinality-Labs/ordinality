//! Trusted workflow (task 5.4, requirement 11.4).
//!
//! A CI workflow has untrusted candidate jobs that run the candidate's code and
//! one enrolled attester job that signs the result. The signing key must never
//! reach a job that runs candidate code. [`validate`] checks a declared
//! [`Workflow`] and returns a [`Validated`] token; [`attest_decision`] needs that
//! token, so no verdict is attested for a workflow that was not checked.

use std::collections::BTreeSet;

use crate::ci_coordinator::Verdict;

/// Role of a job.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum JobRole {
    /// Runs the candidate's code. Untrusted.
    Candidate,
    /// Reads the candidate's result and signs it. Trusted.
    Attester,
}

/// A secret a job may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Secret {
    /// The runner signing key.
    SigningKey,
    /// A provider access token.
    ProviderToken,
}

/// One declared job.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Job {
    /// Unique job name.
    pub name: String,
    /// Role.
    pub role: JobRole,
    /// Secrets the job holds.
    pub secrets: Vec<Secret>,
    /// True when the job executes code from the candidate.
    pub runs_candidate_code: bool,
    /// Names of jobs that must finish first.
    pub needs: Vec<String>,
    /// Service account the job signs as, for an attester.
    pub account: Option<[u8; 16]>,
}

/// A declared workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Workflow {
    /// Jobs in declaration order.
    pub jobs: Vec<Job>,
}

/// A refused workflow. Each carries the job name it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum WorkflowError {
    /// Two jobs share a name.
    DuplicateJob(String),
    /// No candidate job.
    NoCandidate,
    /// Not exactly one attester job.
    AttesterCount(usize),
    /// A candidate job holds the signing key.
    SigningKeyInCandidate(String),
    /// The attester executes candidate code.
    AttesterRunsCandidateCode(String),
    /// The attester does not wait for this candidate job.
    AttesterIgnoresCandidate(String),
    /// A candidate job waits on the attester.
    CandidateWaitsOnAttester(String),
    /// The attester does not hold exactly one signing key.
    AttesterKey(String),
    /// The attester's account is missing or not enrolled.
    AttesterNotEnrolled(String),
}

/// Proof that a workflow passed [`validate`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Validated {
    attester: String,
}

impl Validated {
    /// Name of the attester job.
    pub(crate) fn attester(&self) -> &str {
        &self.attester
    }
}

/// Checks the separation rules; the first failure wins.
pub(crate) fn validate(
    workflow: &Workflow,
    enrolled: &[[u8; 16]],
) -> Result<Validated, WorkflowError> {
    let mut seen = BTreeSet::new();
    for job in &workflow.jobs {
        if !seen.insert(job.name.as_str()) {
            return Err(WorkflowError::DuplicateJob(job.name.clone()));
        }
    }
    let candidates: Vec<&Job> = workflow
        .jobs
        .iter()
        .filter(|j| j.role == JobRole::Candidate)
        .collect();
    let attesters: Vec<&Job> = workflow
        .jobs
        .iter()
        .filter(|j| j.role == JobRole::Attester)
        .collect();
    if candidates.is_empty() {
        return Err(WorkflowError::NoCandidate);
    }
    for c in &candidates {
        if c.secrets.contains(&Secret::SigningKey) {
            return Err(WorkflowError::SigningKeyInCandidate(c.name.clone()));
        }
    }
    let [attester] = attesters.as_slice() else {
        return Err(WorkflowError::AttesterCount(attesters.len()));
    };
    if attester.runs_candidate_code {
        return Err(WorkflowError::AttesterRunsCandidateCode(
            attester.name.clone(),
        ));
    }
    for c in &candidates {
        if c.needs.contains(&attester.name) {
            return Err(WorkflowError::CandidateWaitsOnAttester(c.name.clone()));
        }
        if !attester.needs.contains(&c.name) {
            return Err(WorkflowError::AttesterIgnoresCandidate(c.name.clone()));
        }
    }
    let keys = attester
        .secrets
        .iter()
        .filter(|s| **s == Secret::SigningKey)
        .count();
    if keys != 1 {
        return Err(WorkflowError::AttesterKey(attester.name.clone()));
    }
    match attester.account {
        Some(a) if enrolled.contains(&a) => Ok(Validated {
            attester: attester.name.clone(),
        }),
        _ => Err(WorkflowError::AttesterNotEnrolled(attester.name.clone())),
    }
}

/// What the attester does with a coordinator verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum AttestDecision {
    /// Sign a statement for the completed run.
    Sign,
    /// Sign nothing; the run produced no result for the candidate.
    Withhold,
}

/// A provider failure is never attested; every completed run is.
pub(crate) fn attest_decision(_workflow: &Validated, verdict: Verdict) -> AttestDecision {
    match verdict {
        Verdict::ProviderFailed(_) => AttestDecision::Withhold,
        Verdict::Passed | Verdict::CodeFailed | Verdict::Skipped => AttestDecision::Sign,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ci_coordinator::ProviderFailure;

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
}
