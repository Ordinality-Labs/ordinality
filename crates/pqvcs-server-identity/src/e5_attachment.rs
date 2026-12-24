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
    const fn new(mismatch: Mismatch, index: usize) -> Self {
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

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire_test_support::rec_codec as e;

    // Feature: m4-server-core, Property AT-C19: E5 ordered attachment refuses dropped tails and swaps

    const DELEGATOR: [u8; 48] = [0xd; 48];

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo: [2; 16],
            native: HashAlg::Sha384,
        }
    }

    fn op(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn presented(fills: &[u8]) -> Vec<PresentedOp> {
        fills
            .iter()
            .map(|fill| PresentedOp {
                id: op(*fill),
                run: [3; 16],
                grant: op(7),
                delegator: DELEGATOR,
            })
            .collect()
    }

    fn agent_bytes(kind: u64, fills: &[u8]) -> Vec<u8> {
        let list: Vec<Vec<u8>> = fills.iter().map(|f| e::b(&op(*f))).collect();
        [
            e::u(kind),
            e::d(1),
            e::d(2),
            e::d(3),
            e::b(&op(7)),
            e::b(&op(10)),
            e::b(&op(13)),
            e::id384(9),
            e::list(&list),
            e::id384(8),
        ]
        .concat()
    }

    fn summary(fills: &[u8]) -> E5Summary {
        E5Summary::decode(&agent_bytes(KIND_AGENT, fills), &expect()).unwrap()
    }

    const RUN: &[u8] = &[10, 11, 12, 11, 13];

    #[test]
    fn kinds_roundtrip() {
        let agent = agent_bytes(KIND_AGENT, RUN);
        assert_eq!(
            E5Summary::decode(&agent, &expect())
                .unwrap()
                .encode()
                .unwrap(),
            agent
        );
        let reduced = agent_bytes(KIND_REDUCED, &[]);
        assert!(matches!(
            E5Summary::decode(&reduced, &expect()).unwrap().body,
            Body::Reduced(_)
        ));
        let human = [e::u(1), e::d(1), e::d(2), e::b(&op(5)), e::id384(9)].concat();
        let full = [
            e::u(4),
            e::d(1),
            e::d(2),
            e::b(&op(5)),
            e::id384(9),
            e::list(&[e::b(&op(4)), e::b(&op(5))]),
        ]
        .concat();
        for bytes in [human, full] {
            assert_eq!(
                E5Summary::decode(&bytes, &expect())
                    .unwrap()
                    .encode()
                    .unwrap(),
                bytes
            );
        }
    }

    #[test]
    fn decode_negatives_have_exact_positions() {
        let ok = agent_bytes(KIND_AGENT, RUN);
        let mut kind = ok.clone();
        kind[7] = 5;
        assert_eq!(
            E5Summary::decode(&kind, &expect()),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 7))
        );
        let foreign = Expect {
            domain: [9; 16],
            ..expect()
        };
        assert_eq!(
            E5Summary::decode(&ok, &foreign),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 12))
        );
        // reduced with a list, agent with an empty list
        let reduced_list = agent_bytes(KIND_REDUCED, RUN);
        assert_eq!(
            E5Summary::decode(&reduced_list, &expect())
                .unwrap_err()
                .kind,
            RecordErrorKind::InvalidValue
        );
        let empty_agent = agent_bytes(KIND_AGENT, &[]);
        assert_eq!(
            E5Summary::decode(&empty_agent, &expect()).unwrap_err().kind,
            RecordErrorKind::InvalidValue
        );
        // op of the wrong width
        let bad = [e::u(1), e::d(1), e::d(2), e::b(&[5; 47]), e::id384(9)].concat();
        assert_eq!(
            E5Summary::decode(&bad, &expect()),
            Err(RecordError::new(RecordErrorKind::Malformed, 8 + 20 + 20))
        );
        let mut trailing = ok;
        trailing.push(0);
        assert_eq!(
            E5Summary::decode(&trailing, &expect()).unwrap_err().kind,
            RecordErrorKind::TrailingBytes
        );
    }

    #[test]
    fn positive_ordered_match_and_repeats_are_kept() {
        let s = summary(RUN);
        assert_eq!(
            verify_ordered(&s, &presented(RUN), &TypedId::sha384_filled(9), &DELEGATOR),
            Ok(Verified::OrderAndCount)
        );
    }

    #[test]
    fn dropped_tail_and_swap_fail_even_with_matching_final_view() {
        let s = summary(RUN);
        let err = |ops: &[PresentedOp]| {
            verify_ordered(&s, ops, &TypedId::sha384_filled(9), &DELEGATOR).unwrap_err()
        };
        let tail = presented(&RUN[..4]);
        assert_eq!(err(&tail), AttachmentError::new(Mismatch::Count, 4));
        let head = presented(&RUN[1..]);
        assert_eq!(err(&head), AttachmentError::new(Mismatch::Count, 4));
        let swapped = presented(&[10, 12, 11, 11, 13]);
        assert_eq!(err(&swapped), AttachmentError::new(Mismatch::Order, 1));
        let wrong_first = presented(&[99, 11, 12, 11, 13]);
        assert_eq!(err(&wrong_first), AttachmentError::new(Mismatch::First, 0));
        let wrong_last = presented(&[10, 11, 12, 11, 99]);
        assert_eq!(err(&wrong_last), AttachmentError::new(Mismatch::Last, 4));
        assert_eq!(err(&[]), AttachmentError::new(Mismatch::Count, 0));
    }

    #[test]
    fn run_grant_delegator_and_view_are_each_checked() {
        let s = summary(RUN);
        let mut ops = presented(RUN);
        ops[2].run = [4; 16];
        assert_eq!(
            verify_ordered(&s, &ops, &TypedId::sha384_filled(9), &DELEGATOR),
            Err(AttachmentError::new(Mismatch::Run, 2))
        );
        let mut ops = presented(RUN);
        ops[3].grant = op(8);
        assert_eq!(
            verify_ordered(&s, &ops, &TypedId::sha384_filled(9), &DELEGATOR),
            Err(AttachmentError::new(Mismatch::Grant, 3))
        );
        let mut ops = presented(RUN);
        ops[1].delegator = [0xe; 48];
        assert_eq!(
            verify_ordered(&s, &ops, &TypedId::sha384_filled(9), &DELEGATOR),
            Err(AttachmentError::new(Mismatch::Delegator, 1))
        );
        assert_eq!(
            verify_ordered(&s, &presented(RUN), &TypedId::sha384_filled(1), &DELEGATOR),
            Err(AttachmentError::new(Mismatch::FinalView, 0))
        );
        assert_eq!(
            verify_ordered(&s, &presented(RUN), &TypedId::sha384_filled(9), &[0; 48]),
            Err(AttachmentError::new(Mismatch::Delegator, 0))
        );
    }

    #[test]
    fn reduced_proves_only_the_final_view() {
        let reduced = E5Summary::decode(&agent_bytes(KIND_REDUCED, &[]), &expect()).unwrap();
        assert_eq!(
            verify_ordered(&reduced, &[], &TypedId::sha384_filled(9), &DELEGATOR),
            Ok(Verified::FinalViewOnly)
        );
    }

    #[test]
    fn full_human_checks_order_and_head() {
        let full = [
            e::u(4),
            e::d(1),
            e::d(2),
            e::b(&op(5)),
            e::id384(9),
            e::list(&[e::b(&op(4)), e::b(&op(5))]),
        ]
        .concat();
        let s = E5Summary::decode(&full, &expect()).unwrap();
        assert_eq!(
            verify_ordered(
                &s,
                &presented(&[4, 5]),
                &TypedId::sha384_filled(9),
                &DELEGATOR
            ),
            Ok(Verified::OrderAndCount)
        );
        assert_eq!(
            verify_ordered(
                &s,
                &presented(&[5, 4]),
                &TypedId::sha384_filled(9),
                &DELEGATOR
            ),
            Err(AttachmentError::new(Mismatch::Last, 1))
        );
    }

    #[test]
    fn land_has_exactly_two_inputs_in_order() {
        let (source, blob) = (TypedId::sha384_filled(1), TypedId::sha384_filled(2));
        assert_eq!(
            check_inputs(&[source.clone(), blob.clone()], &source, &blob),
            Ok(())
        );
        let three = [source.clone(), blob.clone(), TypedId::sha384_filled(3)];
        assert_eq!(
            check_inputs(&three, &source, &blob),
            Err(AttachmentError::new(Mismatch::InputCount, 3))
        );
        assert_eq!(
            check_inputs(&[blob.clone(), source.clone()], &source, &blob),
            Err(AttachmentError::new(Mismatch::SourceInput, 0))
        );
        assert_eq!(
            check_inputs(&[source.clone(), TypedId::sha384_filled(9)], &source, &blob),
            Err(AttachmentError::new(Mismatch::SummaryInput, 1))
        );
    }
}
