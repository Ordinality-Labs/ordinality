//! E5 ordered attachment (task 1.56): the canonical summary blob and its checks.
//!
//! Every new Land signs exactly two inputs: `[0]` the native source change
//! revision and `[1]` the ID of the canonical summary blob. No third input
//! (not the device boundary, not a Git ID) is allowed. The blob is
//!
//! ```text
//! U(1) human     = D(domain) || D(repo) || B(opHead) || ID(finalView)
//! U(2) agent     = D(domain) || D(repo) || D(run) || B(grantID) || B(startOp)
//!                  || B(terminalOp) || ID(finalView) || L(B(opID)) || ID(boundaryPayload)
//! U(3) reduced   = the U(2) layout with an empty list
//! U(4) full human= U(1) fields || L(B(opID))
//! ```
//!
//! Op lists keep execution order: they are not sorted and may repeat an ID.
//! Wire table section 1.41 "E5 summary blobs"; design "Signed E5 input and
//! recorded boundary". Every op, grant and head ID is a native-width hash
//! (assumption: the table says `B`, the log's native hash fixes the width).
//!
//! [`verify_ordered`] compares the summary with the presented ordered ops by
//! count, first, last, order, run, grant and delegator, then the final view,
//! so a dropped tail or a swapped pair is refused even when the final view
//! matches. The core has no hash function: the caller computes the summary
//! blob ID and passes it to [`check_inputs`]. A reduced summary can verify
//! only its final view, never the undisclosed list.

use std::fmt;

use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, TypedId,
};

/// Kind 1: human collapsed summary.
pub const KIND_HUMAN: u64 = 1;
/// Kind 2: agent signed-records summary.
pub const KIND_AGENT: u64 = 2;
/// Kind 3: reduced agent summary (empty list).
pub const KIND_REDUCED: u64 = 3;
/// Kind 4: full human upload (replaces kind 1).
pub const KIND_HUMAN_FULL: u64 = 4;
/// Inputs a Land action signs.
pub const LAND_INPUTS: usize = 2;

/// What the verifier pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository.
    pub repo: [u8; 16],
    /// Native hash; fixes the width of every op, head and grant ID.
    pub native: HashAlg,
}

/// The agent-run fields shared by kinds 2 and 3.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentSummary {
    /// Run.
    pub run: [u8; 16],
    /// Grant (delegation Entry_ID).
    pub grant: Vec<u8>,
    /// First operation of the run.
    pub start_op: Vec<u8>,
    /// Terminal operation of the run.
    pub terminal_op: Vec<u8>,
    /// Ops in execution order; empty for kind 3.
    pub ops: Vec<Vec<u8>>,
    /// Payload ID of the device boundary (never an action input).
    pub boundary: TypedId,
}

/// The decoded blob body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Kind 1.
    Human {
        /// Operation head.
        op_head: Vec<u8>,
    },
    /// Kind 4.
    HumanFull {
        /// Operation head.
        op_head: Vec<u8>,
        /// Ops in execution order.
        ops: Vec<Vec<u8>>,
    },
    /// Kind 2.
    Agent(AgentSummary),
    /// Kind 3.
    Reduced(AgentSummary),
}

/// A decoded summary blob.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct E5Summary {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository.
    pub repo: [u8; 16],
    /// Final view.
    pub final_view: TypedId,
    /// Kind-specific fields.
    pub body: Body,
}

impl E5Summary {
    /// Decodes exactly one summary against the verifier's pins.
    pub fn decode(input: &[u8], expect: &Expect) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        let kind = r.u64_range(KIND_HUMAN, KIND_HUMAN_FULL)?;
        let domain = r.b_exact(16)?;
        if domain.bytes != expect.domain {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                domain.start,
            ));
        }
        let repo = r.b_exact(16)?;
        if repo.bytes != expect.repo {
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, repo.start));
        }
        let (final_view, body) = match kind {
            KIND_HUMAN | KIND_HUMAN_FULL => {
                let op_head = native_b(&mut r, expect)?;
                let final_view = r.id()?;
                if kind == KIND_HUMAN {
                    (final_view, Body::Human { op_head })
                } else {
                    let ops = op_list(&mut r, expect)?;
                    (final_view, Body::HumanFull { op_head, ops })
                }
            }
            _ => {
                let run = r.d()?;
                let grant = native_b(&mut r, expect)?;
                let start_op = native_b(&mut r, expect)?;
                let terminal_op = native_b(&mut r, expect)?;
                let final_view = r.id()?;
                let list_at = r.pos();
                let ops = op_list(&mut r, expect)?;
                if (kind == KIND_REDUCED) != ops.is_empty() {
                    return Err(RecordError::new(RecordErrorKind::InvalidValue, list_at));
                }
                let boundary = r.id()?;
                let summary = AgentSummary {
                    run,
                    grant,
                    start_op,
                    terminal_op,
                    ops,
                    boundary,
                };
                let body = if kind == KIND_AGENT {
                    Body::Agent(summary)
                } else {
                    Body::Reduced(summary)
                };
                (final_view, body)
            }
        };
        r.finish()?;
        Ok(Self {
            domain: expect.domain,
            repo: expect.repo,
            final_view,
            body,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        let kind = match &self.body {
            Body::Human { .. } => KIND_HUMAN,
            Body::HumanFull { .. } => KIND_HUMAN_FULL,
            Body::Agent(_) => KIND_AGENT,
            Body::Reduced(_) => KIND_REDUCED,
        };
        put_u64(&mut out, kind);
        put_b(&mut out, &self.domain)?;
        put_b(&mut out, &self.repo)?;
        match &self.body {
            Body::Human { op_head } => {
                put_b(&mut out, op_head)?;
                put_id(&mut out, &self.final_view)?;
            }
            Body::HumanFull { op_head, ops } => {
                put_b(&mut out, op_head)?;
                put_id(&mut out, &self.final_view)?;
                put_ops(&mut out, ops)?;
            }
            Body::Agent(agent) | Body::Reduced(agent) => {
                put_b(&mut out, &agent.run)?;
                put_b(&mut out, &agent.grant)?;
                put_b(&mut out, &agent.start_op)?;
                put_b(&mut out, &agent.terminal_op)?;
                put_id(&mut out, &self.final_view)?;
                put_ops(&mut out, &agent.ops)?;
                put_id(&mut out, &agent.boundary)?;
            }
        }
        Ok(out)
    }
}

fn native_b(r: &mut Reader<'_>, expect: &Expect) -> Result<Vec<u8>, RecordError> {
    Ok(r.b_exact(expect.native.width())?.bytes.to_vec())
}

fn op_list(r: &mut Reader<'_>, expect: &Expect) -> Result<Vec<Vec<u8>>, RecordError> {
    let count = r.count(4)?;
    let mut ops = Vec::new();
    for _ in 0..count {
        ops.push(native_b(r, expect)?);
    }
    Ok(ops)
}

fn put_ops(out: &mut Vec<u8>, ops: &[Vec<u8>]) -> Result<(), RecordError> {
    put_n(out, ops.len())?;
    for op in ops {
        put_b(out, op)?;
    }
    Ok(())
}

/// What went wrong when comparing a summary with the presented evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Mismatch {
    /// The action does not sign exactly two inputs.
    InputCount,
    /// Input `[0]` is not the source change revision.
    SourceInput,
    /// Input `[1]` is not the summary blob ID.
    SummaryInput,
    /// The presented op count differs from the summary's.
    Count,
    /// The first op is not the start op.
    First,
    /// The last op is not the terminal op.
    Last,
    /// An op differs from the summary at this position.
    Order,
    /// An op belongs to a different run.
    Run,
    /// An op was issued under a different grant.
    Grant,
    /// An op's delegator differs from the pinned delegator.
    Delegator,
    /// The final view differs.
    FinalView,
}

/// A refusal with the zero-based op index (0 for scalars).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttachmentError {
    /// What failed.
    pub mismatch: Mismatch,
    /// Index of the offending op or input.
    pub index: usize,
}

impl AttachmentError {
    #[doc(hidden)]
    pub const fn new(mismatch: Mismatch, index: usize) -> Self {
        Self { mismatch, index }
    }
}

impl fmt::Display for AttachmentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ERR_E5_{:?} at item {}", self.mismatch, self.index)
    }
}

impl std::error::Error for AttachmentError {}

/// Checks the Land action's input slots: `[0]` source revision, `[1]` summary.
pub fn check_inputs(
    inputs: &[TypedId],
    source: &TypedId,
    summary_id: &TypedId,
) -> Result<(), AttachmentError> {
    if inputs.len() != LAND_INPUTS {
        return Err(AttachmentError::new(Mismatch::InputCount, inputs.len()));
    }
    let mut slots = inputs.iter();
    if slots.next() != Some(source) {
        return Err(AttachmentError::new(Mismatch::SourceInput, 0));
    }
    if slots.next() != Some(summary_id) {
        return Err(AttachmentError::new(Mismatch::SummaryInput, 1));
    }
    Ok(())
}

/// One presented, authenticated operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PresentedOp {
    /// Operation ID.
    pub id: Vec<u8>,
    /// Run the op belongs to.
    pub run: [u8; 16],
    /// Grant the op was issued under.
    pub grant: Vec<u8>,
    /// Delegator Key_ID of that grant.
    pub delegator: [u8; 48],
}

/// What a successful comparison establishes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verified {
    /// Count, first, last, order, run, grant, delegator and view all match.
    OrderAndCount,
    /// Only the final view matched: the undisclosed list is not checked.
    FinalViewOnly,
}

/// Compares `summary` with the ordered presented ops and the delegator.
pub fn verify_ordered(
    summary: &E5Summary,
    ops: &[PresentedOp],
    final_view: &TypedId,
    delegator: &[u8; 48],
) -> Result<Verified, AttachmentError> {
    if summary.final_view != *final_view {
        return Err(AttachmentError::new(Mismatch::FinalView, 0));
    }
    match &summary.body {
        Body::Human { .. } => Ok(Verified::FinalViewOnly),
        Body::Reduced(_) => Ok(Verified::FinalViewOnly),
        Body::HumanFull {
            op_head,
            ops: listed,
        } => {
            compare(listed, ops, None, Some(op_head), None)?;
            Ok(Verified::OrderAndCount)
        }
        Body::Agent(agent) => {
            compare(
                &agent.ops,
                ops,
                Some(&agent.start_op),
                Some(&agent.terminal_op),
                Some((&agent.run, &agent.grant, delegator)),
            )?;
            Ok(Verified::OrderAndCount)
        }
    }
}

type Binding<'a> = (&'a [u8; 16], &'a Vec<u8>, &'a [u8; 48]);

fn compare(
    listed: &[Vec<u8>],
    ops: &[PresentedOp],
    first: Option<&Vec<u8>>,
    last: Option<&Vec<u8>>,
    binding: Option<Binding<'_>>,
) -> Result<(), AttachmentError> {
    if listed.len() != ops.len() || ops.is_empty() {
        return Err(AttachmentError::new(Mismatch::Count, ops.len()));
    }
    if let Some(first) = first {
        if listed.first() != Some(first) || ops.first().map(|op| &op.id) != Some(first) {
            return Err(AttachmentError::new(Mismatch::First, 0));
        }
    }
    if let Some(last) = last {
        let last_index = ops.len().saturating_sub(1);
        if listed.last() != Some(last) || ops.last().map(|op| &op.id) != Some(last) {
            return Err(AttachmentError::new(Mismatch::Last, last_index));
        }
    }
    for (index, (listed_id, op)) in listed.iter().zip(ops).enumerate() {
        if *listed_id != op.id {
            return Err(AttachmentError::new(Mismatch::Order, index));
        }
        if let Some((run, grant, delegator)) = binding {
            if op.run != *run {
                return Err(AttachmentError::new(Mismatch::Run, index));
            }
            if op.grant != *grant {
                return Err(AttachmentError::new(Mismatch::Grant, index));
            }
            if op.delegator != *delegator {
                return Err(AttachmentError::new(Mismatch::Delegator, index));
            }
        }
    }
    Ok(())
}
