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
#[doc(hidden)]
pub enum JobRole {
    /// Runs the candidate's code. Untrusted.
    Candidate,
    /// Reads the candidate's result and signs it. Trusted.
    Attester,
}

/// A secret a job may hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum Secret {
    /// The runner signing key.
    SigningKey,
    /// A provider access token.
    ProviderToken,
}

/// One declared job.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Job {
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
#[doc(hidden)]
pub struct Workflow {
    /// Jobs in declaration order.
    pub jobs: Vec<Job>,
}

/// A refused workflow. Each carries the job name it concerns.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum WorkflowError {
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
#[doc(hidden)]
pub struct Validated {
    attester: String,
}

impl Validated {
    /// Name of the attester job.
    #[doc(hidden)]
    pub fn attester(&self) -> &str {
        &self.attester
    }
}

/// Checks the separation rules; the first failure wins.
#[doc(hidden)]
pub fn validate(workflow: &Workflow, enrolled: &[[u8; 16]]) -> Result<Validated, WorkflowError> {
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
#[doc(hidden)]
pub enum AttestDecision {
    /// Sign a statement for the completed run.
    Sign,
    /// Sign nothing; the run produced no result for the candidate.
    Withhold,
}

/// A provider failure is never attested; every completed run is.
#[doc(hidden)]
pub fn attest_decision(_workflow: &Validated, verdict: Verdict) -> AttestDecision {
    match verdict {
        Verdict::ProviderFailed(_) => AttestDecision::Withhold,
        Verdict::Passed | Verdict::CodeFailed | Verdict::Skipped => AttestDecision::Sign,
    }
}
