//! `checkstmt/v1` (task 1.33): a signed statement that a runner ran a check.
//!
//! ```text
//! tag(checkstmt/v1) + SH + CTX + ID(candidate) + ID(sourceTree) + ID(baseTree)
//!   + ID(resultTree) + ID(policy) + ID(toolchain) + ID(dependencies) + ID(testPlan)
//!   + D(runner) + U(outcome) + U(startedMs) + U(endedMs)
//! ```
//!
//! Outcome 1 pass, 2 fail, 3 error, 4 skipped; `endedMs >= startedMs`. The
//! statement is signed with the runner purpose by an enrolled service account
//! and is evidence only: it is never an approval. It binds the exact candidate,
//! trees, policy, toolchain, dependencies and test plan, so a result for any
//! other input is stale and refused ([`CheckStatement::check_fresh`]). A
//! required check with no applicable statement stays pending, and a statement
//! that is not a pass never passes it ([`required_check`]).
//!
//! Status `companion-gated` (wire table row 1.33, decision DW-04, requirement
//! 11.4): the codec encodes and decodes, and [`CheckStatement::admit`] refuses
//! until the signed capability manifest enables it. shortcut: no manifest exists
//! in the core yet, so callers pass `capability_enabled = false`. The grammar is
//! the worker's own and needs independent review (K06) before it is enabled.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// The exact tag, including the terminal NUL (19 bytes).
pub const TAG: &[u8] = b"pqvcs/checkstmt/v1\0";

/// Result of one check run.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Outcome {
    /// The check passed.
    Pass = 1,
    /// The check failed.
    Fail = 2,
    /// The runner could not complete the check.
    Error = 3,
    /// The check was skipped.
    Skipped = 4,
}

/// Status of a required check.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RequiredCheck {
    /// No applicable statement yet.
    Pending,
    /// A fresh, enrolled-runner pass.
    Passed,
    /// A statement exists and it is not a pass.
    Refused,
}

/// The inputs a statement must match to be fresh.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expected {
    /// Candidate.
    pub candidate: TypedId,
    /// Source tree.
    pub source_tree: TypedId,
    /// Base tree.
    pub base_tree: TypedId,
    /// Result tree.
    pub result_tree: TypedId,
    /// Policy.
    pub policy: TypedId,
    /// Toolchain.
    pub toolchain: TypedId,
    /// Dependencies.
    pub dependencies: TypedId,
    /// Test plan.
    pub test_plan: TypedId,
}

/// A decoded `checkstmt/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckStatement {
    /// Signed header of the runner key.
    pub header: SignedHeader,
    /// Scope.
    pub ctx: Ctx,
    /// The eight inputs the run covered.
    pub inputs: Expected,
    /// Runner service account.
    pub runner: [u8; 16],
    /// Result.
    pub outcome: Outcome,
    /// Start time in milliseconds.
    pub started_ms: u64,
    /// End time in milliseconds, at least `started_ms`.
    pub ended_ms: u64,
}

impl CheckStatement {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx = r.ctx()?;
        let inputs = Expected {
            candidate: r.id()?,
            source_tree: r.id()?,
            base_tree: r.id()?,
            result_tree: r.id()?,
            policy: r.id()?,
            toolchain: r.id()?,
            dependencies: r.id()?,
            test_plan: r.id()?,
        };
        let runner = r.d()?;
        let outcome = match r.u64_range(1, 4)? {
            1 => Outcome::Pass,
            2 => Outcome::Fail,
            3 => Outcome::Error,
            _ => Outcome::Skipped,
        };
        let started_ms = r.u64()?;
        let ended_at = r.pos();
        let ended_ms = r.u64()?;
        if ended_ms < started_ms {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                ended_at.saturating_add(7),
            ));
        }
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            inputs,
            runner,
            outcome,
            started_ms,
            ended_ms,
        })
    }

    fn ids(inputs: &Expected) -> [&TypedId; 8] {
        [
            &inputs.candidate,
            &inputs.source_tree,
            &inputs.base_tree,
            &inputs.result_tree,
            &inputs.policy,
            &inputs.toolchain,
            &inputs.dependencies,
            &inputs.test_plan,
        ]
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        for id in Self::ids(&self.inputs) {
            put_id(&mut out, id)?;
        }
        put_b(&mut out, &self.runner)?;
        put_u64(&mut out, self.outcome as u64);
        put_u64(&mut out, self.started_ms);
        put_u64(&mut out, self.ended_ms);
        Ok(out)
    }

    /// Admission. Refused while the capability is off, for a profile that is
    /// not active, and for a signature that is not of the runner purpose.
    pub fn admit(
        &self,
        active: &ProfileSet,
        capability_enabled: bool,
        signed_with_runner_purpose: bool,
    ) -> Result<(), RecordError> {
        if !capability_enabled {
            return Err(RecordError::companion_gated());
        }
        self.header.admit(active)?;
        if !signed_with_runner_purpose {
            return Err(RecordError::new(RecordErrorKind::NotEnabled, 0));
        }
        Ok(())
    }

    /// The runner must be an enrolled service account: any other is
    /// `NotEnabled` at the first content byte of the runner.
    pub fn check_runner(&self, enrolled: &[[u8; 16]]) -> Result<(), RecordError> {
        if enrolled.contains(&self.runner) {
            return Ok(());
        }
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        for id in Self::ids(&self.inputs) {
            put_id(&mut out, id)?;
        }
        Err(RecordError::new(
            RecordErrorKind::NotEnabled,
            out.len().saturating_add(4),
        ))
    }

    /// A result is fresh only for exactly the inputs it names. The first input
    /// that differs is `ScopeMismatch` at its first content byte, so a result
    /// for an older candidate, tree, policy, toolchain, dependency set or test
    /// plan is refused as stale.
    pub fn check_fresh(&self, expected: &Expected) -> Result<(), RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        for (have, want) in Self::ids(&self.inputs).into_iter().zip(Self::ids(expected)) {
            if have != want {
                return Err(RecordError::new(
                    RecordErrorKind::ScopeMismatch,
                    out.len().saturating_add(4),
                ));
            }
            put_id(&mut out, have)?;
        }
        Ok(())
    }
}

/// Status of a required check given the statement found for it, if any. Missing
/// evidence is pending, never passed; a skipped, failed or errored run is refused.
pub fn required_check(statement: Option<&CheckStatement>) -> RequiredCheck {
    match statement.map(|s| s.outcome) {
        None => RequiredCheck::Pending,
        Some(Outcome::Pass) => RequiredCheck::Passed,
        Some(_) => RequiredCheck::Refused,
    }
}
