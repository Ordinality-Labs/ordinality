//! Observed run recorder (task 4.27, requirements 11.2/11.6).
//!
//! This is the sans-I/O client recorder boundary for one agent run. The
//! adapter must construct it before the run starts, serialize every admission
//! through [`ObservedRunRecorder::append`] as the operation happens, and keep
//! recorder state outside the workload's control. Every successful append
//! returns an [`ObservationReceipt`]; the adapter must durably append that
//! receipt (or an equivalent encoding of the same facts) before admitting the
//! operation to the run and before any later candidate presentation. If that
//! durable append fails or trusted state is later found torn, the adapter must
//! call [`ObservedRunRecorder::mark_interrupted`] with the number of receipts
//! in the trusted durable prefix before sealing or accepting more evidence. A
//! failed receipt and any torn suffix are excluded from that prefix. This
//! core deliberately performs no filesystem, process, network, clock or signature
//! I/O.
//!
//! The recorder independently accumulates the exact operation order, input and
//! output views, and per-signer previous-operation link for the fresh agent
//! key. Because that key exists only for one run, a broken agent chain is
//! evidence that observation missed history; the recorder becomes interrupted
//! and can never later upgrade that incomplete prefix to a closed boundary.
//! The delegator device's global chain may contain unrelated operations, so
//! its link is recorded but not interpreted as run ordering.
//!
//! [`ObservedRunRecorder::finish`] freezes the independent count and order
//! digest. A normal agent `RUN_END` remains distinct from a device-forced
//! `RUN_CLOSED` for a killed wrapper. An open or interrupted observation is
//! not closed-run evidence. Replayed or presented operations are refused as
//! retrospective reconstruction: they may be verified by other means, but they
//! are not independent observation by this recorder.
//!
//! Signature verification, process liveness, durable storage, observer-key
//! enrollment and recorder-profile qualification belong to the adapter and
//! later verifier. Consequently the strongest assurance label exposed here is
//! cooperative `MatchesDeviceBoundary`, never `IndependentlyObserved`.

use std::fmt;

use pqvcs_server_foundation::rec_codec::{Ctx, HashAlg, SignedHeader, TypedId, MAX_LIST_ITEMS};
use pqvcs_server_identity::agentrun::{AgentRun, TERMINAL_RUN_CLOSED, TERMINAL_RUN_END};
use pqvcs_server_identity::agentrun_boundary::order_preimage;
use pqvcs_server_identity::e5_attachment::PresentedOp;
use pqvcs_server_identity::run_delegation_guard::{
    OP_RESCUE, OP_RESTORE, OP_RUN_START, OP_SAVE, OP_SNAPSHOT, OP_UNDO, OP_UNDO_RUN,
};

/// Stable assurance label for a cooperative device boundary.
pub const MATCHES_DEVICE_BOUNDARY: &str = "MatchesDeviceBoundary";
/// Stable assurance label when observation was interrupted.
pub const OBSERVATION_INTERRUPTED: &str = "ObservationInterrupted";

/// How one operation reached the recorder.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationProvenance {
    /// The recorder observed the operation at admission time, before later presentation.
    LiveAppend,
    /// The operation comes from replayed history or a candidate's presented list.
    ReplayedOrPresented,
}

/// The close shape established by the terminal operation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ObservationClose {
    /// Genuine agent `RUN_END` (terminal type 7).
    NormalRunEnd,
    /// Device-forced `RUN_CLOSED` (terminal type 10) for a killed wrapper.
    KilledRunClosed,
}

impl ObservationClose {
    /// Terminal type encoded in `agentrun/v1` kind 3.
    pub const fn terminal_type(self) -> u64 {
        match self {
            Self::NormalRunEnd => TERMINAL_RUN_END,
            Self::KilledRunClosed => TERMINAL_RUN_CLOSED,
        }
    }

    /// Stable machine-readable close label.
    pub const fn label(self) -> &'static str {
        match self {
            Self::NormalRunEnd => "NormalRunEnd",
            Self::KilledRunClosed => "KilledRunClosed",
        }
    }
}

/// Why observation is indeterminate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum InterruptionCause {
    /// The first operation admitted to the recorder was not the run start.
    MissingRunStart,
    /// The fresh agent key's previous-operation chain does not connect to the observed prefix.
    SignerChainGap,
    /// The recorder or its observation channel restarted during the run.
    RecorderRestarted,
    /// Durable recorder state was torn, truncated or otherwise not completely replayed.
    RecorderStateTorn,
    /// The adapter knows that the observation channel dropped a span of operations.
    ObservationChannelGap,
    /// The recorder process, key custody or trusted state is known or suspected to be compromised.
    RecorderCompromised,
}

impl InterruptionCause {
    /// Stable machine-readable interruption label.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MissingRunStart => "MissingRunStart",
            Self::SignerChainGap => "SignerChainGap",
            Self::RecorderRestarted => "RecorderRestarted",
            Self::RecorderStateTorn => "RecorderStateTorn",
            Self::ObservationChannelGap => "ObservationChannelGap",
            Self::RecorderCompromised => "RecorderCompromised",
        }
    }
}

/// An interrupted observation report. The first interruption is retained.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InterruptedObservation {
    /// Why completion cannot be claimed.
    pub cause: InterruptionCause,
    /// Zero-based position of the first operation outside the intact prefix.
    pub position: usize,
    /// Number of live operations in the intact prefix. It is never completed or padded.
    pub observed_prefix_len: usize,
}

impl InterruptedObservation {
    /// The strongest assurance statement for an interrupted observation.
    pub const fn assurance(&self) -> &'static str {
        OBSERVATION_INTERRUPTED
    }
}

/// Current recorder state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecorderState {
    /// The run has no observed terminal yet.
    Open,
    /// A genuine terminal operation was observed.
    Closed(ObservationClose),
    /// Observation is incomplete or indeterminate.
    Interrupted(InterruptedObservation),
}

/// Fixed run scope and signer roles pinned before the run starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecorderConfig {
    /// Signed-record scope for the boundary. Its repository must be present.
    pub ctx: Ctx,
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant Entry_ID digest bytes.
    pub grant: Vec<u8>,
    /// Enrolled delegator-device Key_ID authenticated for the grant and authorized
    /// to force-close this run.
    pub delegator: [u8; 48],
    /// Fresh single-run agent Key_ID.
    pub agent_key: [u8; 48],
    /// Native hash algorithm; fixes operation, grant and view widths.
    pub native: HashAlg,
    /// Maximum operations retained for this run, start and terminal included.
    /// The last slot is reserved for `RUN_END` or `RUN_CLOSED`.
    pub max_operations: usize,
}

/// One operation admitted to the recorder at observation time.
///
/// `op` is the normalized run evidence also used by the E5 boundary checker.
/// The view fields are the exact operation input/output views. They are
/// recorded as evidence; equality with neighboring operations is not required
/// because unrelated operations may interleave in the broader operation log.
/// `previous_signer_op` is the operation's authenticated per-signer chain link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedOperation {
    /// Normalized ordered E5 facts.
    pub op: PresentedOp,
    /// Repository from the authenticated local signed operation context.
    pub repo: [u8; 16],
    /// Key_ID that signed the operation.
    pub signer: [u8; 48],
    /// M2 operation type (`6` start, `7` agent end, `10` device close).
    pub op_type: u64,
    /// Exact input view of the operation.
    pub input_view: TypedId,
    /// Exact output view of the operation. The terminal output view becomes the
    /// boundary final view.
    pub output_view: TypedId,
    /// Exact previous-operation chain hash for this signer; all zero bytes for
    /// that signer's first operation.
    pub previous_signer_op: Vec<u8>,
}

/// Durable sequencing receipt for one successful append.
///
/// This value is a copy of the facts the recorder sequenced. The adapter must
/// make it durable before admitting the operation to the workload or using it
/// in a candidate. The core intentionally does not prescribe the private
/// trusted-recorder storage encoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservationReceipt {
    /// Zero-based position in exact observation order.
    pub sequence: u64,
    /// Number of operations observed through this receipt.
    pub running_count: u64,
    /// The sequenced operation facts.
    pub operation: ObservedOperation,
    /// Close established by this operation, when terminal.
    pub close: Option<ObservationClose>,
}

/// Refusal labels for observed-run recording.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum RecorderErrorKind {
    /// A scalar width, type or configuration value is malformed.
    MalformedInput,
    /// The configured operation bound would be exceeded.
    BoundExceeded,
    /// Run, grant, delegator or scope bytes do not match the pinned values.
    ScopeMismatch,
    /// Replayed or candidate-presented operations cannot become independent observation.
    RetrospectiveReconstruction,
    /// The first live observation is not the agent's run start.
    MissingRunStart,
    /// The fresh agent key's signer chain does not connect to the observed prefix.
    SignerChainInterrupted,
    /// Operation type and signer are not valid for that position in the run.
    InvalidRunOperation,
    /// An operation was offered after the observed terminal.
    PostTerminalOperation,
    /// The recorder is already interrupted and cannot accept completion evidence.
    ObservationInterrupted,
    /// Finalization was requested before a genuine terminal observation.
    ObservationOpen,
    /// The caller-supplied hash returned a digest of the wrong width.
    HashWidthMismatch,
}

impl RecorderErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedInput => "ERR_OBSERVED_RUN_MALFORMED_INPUT",
            Self::BoundExceeded => "ERR_OBSERVED_RUN_BOUND_EXCEEDED",
            Self::ScopeMismatch => "ERR_OBSERVED_RUN_SCOPE_MISMATCH",
            Self::RetrospectiveReconstruction => "ERR_OBSERVED_RUN_RETROSPECTIVE_RECONSTRUCTION",
            Self::MissingRunStart => "ERR_OBSERVED_RUN_MISSING_RUN_START",
            Self::SignerChainInterrupted => "ERR_OBSERVED_RUN_SIGNER_CHAIN_INTERRUPTED",
            Self::InvalidRunOperation => "ERR_OBSERVED_RUN_INVALID_RUN_OPERATION",
            Self::PostTerminalOperation => "ERR_OBSERVED_RUN_POST_TERMINAL_OPERATION",
            Self::ObservationInterrupted => "ERR_OBSERVED_RUN_OBSERVATION_INTERRUPTED",
            Self::ObservationOpen => "ERR_OBSERVED_RUN_OBSERVATION_OPEN",
            Self::HashWidthMismatch => "ERR_OBSERVED_RUN_HASH_WIDTH_MISMATCH",
        }
    }
}

/// A recorder refusal with a stable field and item position.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RecorderError {
    /// Refusal label.
    pub kind: RecorderErrorKind,
    /// Input field or subfield responsible for the refusal.
    pub field: &'static str,
    /// Zero-based operation position, or zero for scalar configuration errors.
    pub position: usize,
}

impl RecorderError {
    const fn new(kind: RecorderErrorKind, field: &'static str, position: usize) -> Self {
        Self {
            kind,
            field,
            position,
        }
    }
}

impl fmt::Display for RecorderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{} in {} at item {}",
            self.kind.code(),
            self.field,
            self.position
        )
    }
}

impl std::error::Error for RecorderError {}

/// Independently frozen closed-run expectation.
///
/// The values are derived only from live recorder appends. They are frozen
/// before candidate presentation and are never recomputed from a presented list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObservedBoundary {
    /// Boundary scope.
    pub ctx: Ctx,
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant Entry_ID digest bytes.
    pub grant: Vec<u8>,
    /// First observed operation.
    pub start_op: Vec<u8>,
    /// Terminal observed operation.
    pub terminal_op: Vec<u8>,
    /// Terminal type: 7 (`RUN_END`) or 10 (`RUN_CLOSED`).
    pub terminal_type: u64,
    /// Number of observed operations, start and terminal included.
    pub observed_count: u64,
    /// Native hash of `L(B(opID))` in exact execution order.
    pub order_digest: Vec<u8>,
    /// Terminal operation's output view.
    pub final_view: TypedId,
    /// Whether this is a normal end or a killed-run forced close.
    pub close: ObservationClose,
}

impl ObservedBoundary {
    /// The strongest observation assurance this core may report.
    pub const fn assurance(&self) -> &'static str {
        MATCHES_DEVICE_BOUNDARY
    }

    /// Builds the unsigned kind-3 boundary value for the observer device to sign.
    ///
    /// The signed header identifies the observer device but this method does not
    /// sign or verify anything. Signature creation belongs to the trusted device adapter.
    pub fn agentrun(&self, signed_header: SignedHeader) -> AgentRun {
        AgentRun {
            signed_header,
            ctx: self.ctx.clone(),
            run: self.run,
            grant: self.grant.clone(),
            start_op: self.start_op.clone(),
            terminal_op: self.terminal_op.clone(),
            terminal_type: self.terminal_type,
            observed_count: self.observed_count,
            order_digest: self.order_digest.clone(),
            final_view: self.final_view.clone(),
        }
    }
}

/// Final recorder outcome.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RecorderFinish {
    /// A closed run with independently frozen count/order evidence.
    Closed(Box<ObservedBoundary>),
    /// Observation was interrupted; no boundary is produced.
    Interrupted(InterruptedObservation),
}

/// Append-only live recorder for one agent run.
#[derive(Debug, Clone)]
pub struct ObservedRunRecorder {
    config: RecorderConfig,
    operations: Vec<ObservedOperation>,
    agent_head: Option<Vec<u8>>,
    state: RecorderState,
}

impl ObservedRunRecorder {
    /// Constructs a recorder before the run starts.
    pub fn new(config: RecorderConfig) -> Result<Self, RecorderError> {
        if config.ctx.repo.is_none() {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "ctx.repo",
                0,
            ));
        }
        if config.grant.len() != config.native.width() {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "grant",
                0,
            ));
        }
        if config.agent_key == config.delegator {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "agent_key",
                0,
            ));
        }
        if config.max_operations < 2 || config.max_operations > MAX_LIST_ITEMS {
            return Err(RecorderError::new(
                RecorderErrorKind::BoundExceeded,
                "max_operations",
                0,
            ));
        }
        Ok(Self {
            config,
            operations: Vec::new(),
            agent_head: None,
            state: RecorderState::Open,
        })
    }

    /// Current state.
    pub const fn state(&self) -> RecorderState {
        self.state
    }

    /// Number of operations in the intact observed prefix.
    pub fn len(&self) -> usize {
        self.operations.len()
    }

    /// Whether no operation has been observed.
    pub fn is_empty(&self) -> bool {
        self.operations.is_empty()
    }

    /// Intact observed prefix. It is never reconstructed or padded after interruption.
    pub fn operations(&self) -> &[ObservedOperation] {
        &self.operations
    }

    /// Records adapter-observed interruption evidence. The first interruption wins.
    ///
    /// Use this when durable recorder state is torn, the recorder restarts while
    /// the run may have progressed, the observation channel reports a gap, or
    /// recorder/key custody is compromised.
    /// `intact_prefix_len` is the number of leading receipts the adapter knows
    /// are durable and intact. Pass the failed receipt's sequence on a failed
    /// write, or the first torn receipt's sequence on storage damage. It must
    /// not exceed the current sequence length; invalid values leave state intact.
    /// The untrusted suffix is discarded, never counted as observed evidence.
    /// This may conservatively interrupt a closed but not yet finalized recorder:
    /// the close shape was observed, yet damaged trusted state means the recorder
    /// cannot honestly persist and freeze the independent expectation.
    pub fn mark_interrupted(
        &mut self,
        cause: InterruptionCause,
        intact_prefix_len: usize,
    ) -> Result<(), RecorderError> {
        if intact_prefix_len > self.operations.len() {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "intact_prefix_len",
                self.operations.len(),
            ));
        }
        if matches!(self.state, RecorderState::Interrupted(_)) {
            return Ok(());
        }
        self.operations.truncate(intact_prefix_len);
        self.interrupt(cause, intact_prefix_len);
        Ok(())
    }

    /// Appends one operation observed at admission time.
    ///
    /// Validation refusals leave the recorder unchanged. A missing run start or
    /// broken fresh-agent chain is different: for authenticated input those are
    /// positive evidence that observation missed history, so the intact prefix is
    /// retained and the recorder becomes interrupted before returning the error.
    pub fn append(
        &mut self,
        operation: ObservedOperation,
        provenance: ObservationProvenance,
    ) -> Result<ObservationReceipt, RecorderError> {
        let position = self.operations.len();
        if provenance != ObservationProvenance::LiveAppend {
            return Err(RecorderError::new(
                RecorderErrorKind::RetrospectiveReconstruction,
                "provenance",
                position,
            ));
        }
        match self.state {
            RecorderState::Interrupted(_) => {
                return Err(RecorderError::new(
                    RecorderErrorKind::ObservationInterrupted,
                    "state",
                    position,
                ));
            }
            RecorderState::Closed(_) => {
                return Err(RecorderError::new(
                    RecorderErrorKind::PostTerminalOperation,
                    "state",
                    position,
                ));
            }
            RecorderState::Open => {}
        }
        self.validate_operation(&operation, position)?;

        let terminal = matches!(operation.op_type, TERMINAL_RUN_END | TERMINAL_RUN_CLOSED);
        if terminal {
            let expected_signer = if operation.op_type == TERMINAL_RUN_CLOSED {
                self.config.delegator
            } else {
                self.config.agent_key
            };
            if operation.signer != expected_signer {
                return Err(RecorderError::new(
                    RecorderErrorKind::InvalidRunOperation,
                    "signer",
                    position,
                ));
            }
        } else {
            let valid_type = matches!(
                operation.op_type,
                OP_RUN_START
                    | OP_SNAPSHOT
                    | OP_SAVE
                    | OP_UNDO
                    | OP_RESTORE
                    | OP_UNDO_RUN
                    | OP_RESCUE
            );
            if !valid_type || operation.signer != self.config.agent_key {
                return Err(RecorderError::new(
                    RecorderErrorKind::InvalidRunOperation,
                    if valid_type { "signer" } else { "op_type" },
                    position,
                ));
            }
        }

        if position == 0 && operation.op_type != OP_RUN_START {
            self.interrupt(InterruptionCause::MissingRunStart, position);
            return Err(RecorderError::new(
                RecorderErrorKind::MissingRunStart,
                "op_type",
                position,
            ));
        }
        if position != 0 && operation.op_type == OP_RUN_START {
            return Err(RecorderError::new(
                RecorderErrorKind::InvalidRunOperation,
                "op_type",
                position,
            ));
        }

        if operation.signer == self.config.agent_key {
            let expected_previous = self
                .agent_head
                .clone()
                .unwrap_or_else(|| vec![0; self.config.native.width()]);
            if operation.previous_signer_op != expected_previous {
                self.interrupt(InterruptionCause::SignerChainGap, position);
                return Err(RecorderError::new(
                    RecorderErrorKind::SignerChainInterrupted,
                    "previous_signer_op",
                    position,
                ));
            }
        }

        if self.operations.len() >= self.config.max_operations
            || (!terminal && self.operations.len().saturating_add(1) >= self.config.max_operations)
        {
            return Err(RecorderError::new(
                RecorderErrorKind::BoundExceeded,
                "max_operations",
                position,
            ));
        }

        let close = match operation.op_type {
            TERMINAL_RUN_END => Some(ObservationClose::NormalRunEnd),
            TERMINAL_RUN_CLOSED => Some(ObservationClose::KilledRunClosed),
            _ => None,
        };
        if operation.signer == self.config.agent_key {
            self.agent_head = Some(operation.op.id.clone());
        }
        self.operations.push(operation.clone());
        if let Some(close) = close {
            self.state = RecorderState::Closed(close);
        }
        let sequence = u64::try_from(position).unwrap_or(u64::MAX);
        Ok(ObservationReceipt {
            sequence,
            running_count: sequence.saturating_add(1),
            operation,
            close,
        })
    }

    /// Freezes the expected count/order evidence or reports interruption.
    ///
    /// Successful closure consumes the recorder, so no later append can mutate
    /// the evidence after it has been frozen for presentation. An interrupted
    /// observation is a report, not an error; an open observation is an error
    /// because unknown terminal evidence is not an open-or-closed ambiguity.
    pub fn finish(self, hash: &dyn Fn(&[u8]) -> Vec<u8>) -> Result<RecorderFinish, RecorderError> {
        let close = match self.state {
            RecorderState::Interrupted(interrupted) => {
                return Ok(RecorderFinish::Interrupted(interrupted));
            }
            RecorderState::Open => {
                return Err(RecorderError::new(
                    RecorderErrorKind::ObservationOpen,
                    "state",
                    self.operations.len(),
                ));
            }
            RecorderState::Closed(close) => close,
        };
        let presented = self
            .operations
            .iter()
            .map(|operation| operation.op.clone())
            .collect::<Vec<_>>();
        let preimage = order_preimage(&presented)
            .map_err(|_| RecorderError::new(RecorderErrorKind::MalformedInput, "orderDigest", 0))?;
        let order_digest = hash(&preimage);
        if order_digest.len() != self.config.native.width() {
            return Err(RecorderError::new(
                RecorderErrorKind::HashWidthMismatch,
                "orderDigest",
                0,
            ));
        }
        let Some(first) = self.operations.first() else {
            return Err(RecorderError::new(
                RecorderErrorKind::MissingRunStart,
                "startOp",
                0,
            ));
        };
        let Some(last) = self.operations.last() else {
            return Err(RecorderError::new(
                RecorderErrorKind::ObservationOpen,
                "terminalOp",
                0,
            ));
        };
        let observed_count = u64::try_from(self.operations.len()).unwrap_or(u64::MAX);
        Ok(RecorderFinish::Closed(Box::new(ObservedBoundary {
            ctx: self.config.ctx,
            run: self.config.run,
            grant: self.config.grant,
            start_op: first.op.id.clone(),
            terminal_op: last.op.id.clone(),
            terminal_type: close.terminal_type(),
            observed_count,
            order_digest,
            final_view: last.output_view.clone(),
            close,
        })))
    }

    fn interrupt(&mut self, cause: InterruptionCause, position: usize) {
        if matches!(self.state, RecorderState::Interrupted(_)) {
            return;
        }
        self.state = RecorderState::Interrupted(InterruptedObservation {
            cause,
            position,
            observed_prefix_len: self.operations.len(),
        });
    }

    fn validate_operation(
        &self,
        operation: &ObservedOperation,
        position: usize,
    ) -> Result<(), RecorderError> {
        let width = self.config.native.width();
        if operation.op.id.len() != width {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "op.id",
                position,
            ));
        }
        if operation.op.run != self.config.run {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "run",
                position,
            ));
        }
        if self.config.ctx.repo != Some(operation.repo) {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "repo",
                position,
            ));
        }
        if operation.op.grant != self.config.grant {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "grantID",
                position,
            ));
        }
        if operation.op.delegator != self.config.delegator {
            return Err(RecorderError::new(
                RecorderErrorKind::ScopeMismatch,
                "delegator",
                position,
            ));
        }
        if !valid_typed_id(&operation.input_view, self.config.native) {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "input_view",
                position,
            ));
        }
        if !valid_typed_id(&operation.output_view, self.config.native) {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "output_view",
                position,
            ));
        }
        if operation.previous_signer_op.len() != width {
            return Err(RecorderError::new(
                RecorderErrorKind::MalformedInput,
                "previous_signer_op",
                position,
            ));
        }
        let keeps_view = matches!(
            operation.op_type,
            OP_RUN_START | TERMINAL_RUN_END | OP_RESCUE
        );
        if keeps_view && operation.input_view != operation.output_view {
            return Err(RecorderError::new(
                RecorderErrorKind::InvalidRunOperation,
                "input_view",
                position,
            ));
        }
        Ok(())
    }
}

fn valid_typed_id(id: &TypedId, native: HashAlg) -> bool {
    id.alg == native && id.digest.len() == native.width()
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::SignedHeader;
    use pqvcs_server_identity::agentrun_boundary::{verify_boundary, Evidence as BoundaryEvidence};
    use pqvcs_server_identity::e5_attachment::AgentSummary;

    // Feature: m4-server-core, Property AT-17/AT-C19: observed run recorder freezes live order/count and refuses reconstruction

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL: [u8; 16] = [2; 16];
    const REPO: [u8; 16] = [3; 16];
    const TARGET: [u8; 16] = [4; 16];
    const RUN: [u8; 16] = [5; 16];
    const DELEGATOR: [u8; 48] = [6; 48];
    const DEVICE: [u8; 48] = [7; 48];
    const AGENT: [u8; 48] = [8; 48];

    fn ctx() -> Ctx {
        Ctx {
            domain: DOMAIN,
            journal: JOURNAL,
            repo: Some(REPO),
            target_log: TARGET,
            policy_epoch: 7,
        }
    }

    fn config() -> RecorderConfig {
        RecorderConfig {
            ctx: ctx(),
            run: RUN,
            grant: bytes(1),
            delegator: DELEGATOR,
            agent_key: AGENT,
            native: HashAlg::Sha384,
            max_operations: 16,
        }
    }

    fn bytes(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn view(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: bytes(fill),
        }
    }

    fn hash(bytes: &[u8]) -> Vec<u8> {
        let acc = bytes.iter().fold(0xcbf2_9ce4_8422_2325_u64, |acc, byte| {
            (acc ^ u64::from(*byte)).wrapping_mul(0x0000_0100_0000_01b3)
        });
        acc.to_be_bytes().repeat(6)
    }

    fn operation(
        fill: u8,
        op_type: u64,
        signer: [u8; 48],
        previous: Option<u8>,
    ) -> ObservedOperation {
        let input_fill = if matches!(op_type, OP_RUN_START | TERMINAL_RUN_END | OP_RESCUE) {
            fill
        } else {
            fill.saturating_sub(1)
        };
        ObservedOperation {
            op: PresentedOp {
                id: bytes(fill),
                run: RUN,
                grant: bytes(1),
                delegator: DELEGATOR,
            },
            repo: REPO,
            signer,
            op_type,
            input_view: view(input_fill),
            output_view: view(fill),
            previous_signer_op: previous.map_or(vec![0; 48], bytes),
        }
    }

    fn start() -> ObservedOperation {
        operation(10, OP_RUN_START, AGENT, None)
    }

    fn middle(fill: u8, previous: u8) -> ObservedOperation {
        operation(fill, 2, AGENT, Some(previous))
    }

    fn terminal(close_type: u64, previous: u8) -> ObservedOperation {
        let (signer, chain_previous) = if close_type == TERMINAL_RUN_CLOSED {
            (DELEGATOR, None)
        } else {
            (AGENT, Some(previous))
        };
        operation(13, close_type, signer, chain_previous)
    }

    fn append(
        recorder: &mut ObservedRunRecorder,
        operation: ObservedOperation,
    ) -> ObservationReceipt {
        recorder
            .append(operation, ObservationProvenance::LiveAppend)
            .unwrap()
    }

    fn normal_recorder() -> ObservedRunRecorder {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        append(&mut recorder, middle(12, 11));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 12));
        recorder
    }

    fn signed_header() -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: b"ML-DSA-87".to_vec(),
            key_ids: vec![DEVICE],
            profile_offset: 0,
        }
    }

    fn presented(ops: &[ObservedOperation]) -> Vec<PresentedOp> {
        ops.iter().map(|operation| operation.op.clone()).collect()
    }

    fn close_boundary(recorder: ObservedRunRecorder) -> ObservedBoundary {
        let RecorderFinish::Closed(boundary) = recorder.finish(&hash).unwrap() else {
            panic!("expected closed observation");
        };
        *boundary
    }

    #[test]
    fn at17_normal_run_end_produces_independent_expected_order_count_and_view() {
        let recorder = normal_recorder();
        let operations = recorder.operations().to_vec();
        let boundary = close_boundary(recorder);
        assert_eq!(boundary.close, ObservationClose::NormalRunEnd);
        assert_eq!(boundary.terminal_type, TERMINAL_RUN_END);
        assert_eq!(boundary.observed_count, 4);
        assert_eq!(boundary.start_op, bytes(10));
        assert_eq!(boundary.terminal_op, bytes(13));
        assert_eq!(boundary.final_view, view(13));
        assert_eq!(boundary.assurance(), MATCHES_DEVICE_BOUNDARY);
        let expected = hash(&order_preimage(&presented(&operations)).unwrap());
        assert_eq!(boundary.order_digest, expected);

        let agentrun = boundary.agentrun(signed_header());
        let payload_id = view(61);
        let summary = AgentSummary {
            run: RUN,
            grant: bytes(1),
            start_op: bytes(10),
            terminal_op: bytes(13),
            ops: presented(&operations)
                .iter()
                .map(|operation| operation.id.clone())
                .collect(),
            boundary: payload_id.clone(),
        };
        let evidence = BoundaryEvidence {
            summary: &summary,
            final_view: &view(13),
            payload_id: &payload_id,
            ops: &presented(&operations),
            terminal_type: TERMINAL_RUN_END,
        };
        assert_eq!(verify_boundary(&agentrun, &evidence, &hash), Ok(()));
    }

    #[test]
    fn at17_killed_run_closed_is_distinct_from_normal_run_end() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        let receipt = append(&mut recorder, terminal(TERMINAL_RUN_CLOSED, 11));
        assert_eq!(receipt.close, Some(ObservationClose::KilledRunClosed));
        let boundary = close_boundary(recorder);
        assert_eq!(boundary.close, ObservationClose::KilledRunClosed);
        assert_eq!(boundary.close.label(), "KilledRunClosed");
        assert_eq!(boundary.terminal_type, TERMINAL_RUN_CLOSED);
        assert_eq!(boundary.observed_count, 3);
    }

    #[test]
    fn at17_interrupted_observation_is_reported_without_a_boundary() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        recorder
            .mark_interrupted(InterruptionCause::RecorderRestarted, 1)
            .unwrap();
        let error = recorder
            .append(middle(11, 10), ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(error.kind, RecorderErrorKind::ObservationInterrupted);
        let finish = recorder.finish(&hash).unwrap();
        assert_eq!(
            finish,
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderRestarted,
                position: 1,
                observed_prefix_len: 1,
            })
        );
        let RecorderFinish::Interrupted(interrupted) = finish else {
            panic!("expected interruption");
        };
        assert_eq!(interrupted.assurance(), OBSERVATION_INTERRUPTED);
    }

    #[test]
    fn atc19_broken_agent_chain_marks_observation_interrupted_without_padding() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let error = recorder
            .append(middle(11, 99), ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::SignerChainInterrupted,
                field: "previous_signer_op",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1, "the gap operation is not padded in");
        assert_eq!(
            recorder.state(),
            RecorderState::Interrupted(InterruptedObservation {
                cause: InterruptionCause::SignerChainGap,
                position: 1,
                observed_prefix_len: 1,
            })
        );
        assert!(matches!(
            recorder.finish(&hash),
            Ok(RecorderFinish::Interrupted(_))
        ));
    }

    #[test]
    fn atc19_retrospective_reconstruction_is_refused_and_does_not_extend_state() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let error = recorder
            .append(middle(11, 10), ObservationProvenance::ReplayedOrPresented)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::RetrospectiveReconstruction,
                field: "provenance",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
        assert_eq!(recorder.state(), RecorderState::Open);
        append(&mut recorder, middle(11, 10));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 11));
        assert_eq!(close_boundary(recorder).observed_count, 3);
    }

    #[test]
    fn atc19_post_terminal_append_is_refused_without_mutating_the_frozen_close() {
        let mut recorder = normal_recorder();
        let error = recorder
            .append(
                operation(14, 2, AGENT, Some(13)),
                ObservationProvenance::LiveAppend,
            )
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::PostTerminalOperation,
                field: "state",
                position: 4,
            }
        );
        let boundary = close_boundary(recorder);
        assert_eq!(boundary.observed_count, 4);
        assert_eq!(boundary.terminal_op, bytes(13));
    }

    #[test]
    fn atc19_order_digest_is_execution_order_not_a_sorted_set() {
        let forward = close_boundary(normal_recorder()).order_digest;
        let mut swapped = ObservedRunRecorder::new(config()).unwrap();
        append(&mut swapped, start());
        append(&mut swapped, middle(12, 10));
        append(&mut swapped, middle(11, 12));
        append(&mut swapped, terminal(TERMINAL_RUN_END, 11));
        let reverse = close_boundary(swapped).order_digest;
        assert_ne!(forward, reverse);
    }

    #[test]
    fn first_live_operation_must_be_run_start_or_the_prefix_is_indeterminate() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        let error = recorder
            .append(middle(11, 10), ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::MissingRunStart,
                field: "op_type",
                position: 0,
            }
        );
        assert_eq!(recorder.len(), 0);
        assert!(matches!(
            recorder.state(),
            RecorderState::Interrupted(InterruptedObservation {
                cause: InterruptionCause::MissingRunStart,
                ..
            })
        ));
    }

    #[test]
    fn invalid_first_offers_leave_recorder_ready_for_genuine_start() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        let wrong_signer = ObservedOperation {
            signer: DEVICE,
            ..middle(11, 10)
        };
        assert_eq!(
            recorder
                .append(wrong_signer, ObservationProvenance::LiveAppend)
                .unwrap_err()
                .kind,
            RecorderErrorKind::InvalidRunOperation
        );
        assert_eq!(recorder.state(), RecorderState::Open);

        let mut unknown = start();
        unknown.op_type = 99;
        assert_eq!(
            recorder
                .append(unknown, ObservationProvenance::LiveAppend)
                .unwrap_err()
                .kind,
            RecorderErrorKind::InvalidRunOperation
        );
        assert_eq!(recorder.state(), RecorderState::Open);
        assert!(recorder.is_empty());
        append(&mut recorder, start());
        append(&mut recorder, terminal(TERMINAL_RUN_END, 10));
        assert_eq!(close_boundary(recorder).observed_count, 2);
    }

    #[test]
    fn operation_from_another_repository_is_refused_without_state_change() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        let foreign = ObservedOperation {
            repo: [9; 16],
            ..start()
        };
        assert_eq!(
            recorder
                .append(foreign, ObservationProvenance::LiveAppend)
                .unwrap_err()
                .kind,
            RecorderErrorKind::ScopeMismatch
        );
        assert_eq!(recorder.state(), RecorderState::Open);
        assert!(recorder.is_empty());
        append(&mut recorder, start());
        append(&mut recorder, terminal(TERMINAL_RUN_END, 10));
        assert_eq!(close_boundary(recorder).ctx.repo, Some(REPO));
    }

    #[test]
    fn final_operation_slot_is_reserved_for_terminal() {
        for limit in [2, 3] {
            for terminal_type in [TERMINAL_RUN_END, TERMINAL_RUN_CLOSED] {
                let mut bounded = config();
                bounded.max_operations = limit;
                let mut recorder = ObservedRunRecorder::new(bounded).unwrap();
                append(&mut recorder, start());
                let previous = if limit == 3 {
                    append(&mut recorder, middle(11, 10));
                    11
                } else {
                    10
                };
                let prefix = recorder.operations().to_vec();
                assert_eq!(
                    recorder
                        .append(middle(12, previous), ObservationProvenance::LiveAppend)
                        .unwrap_err()
                        .kind,
                    RecorderErrorKind::BoundExceeded
                );
                assert_eq!(recorder.operations(), prefix);
                assert_eq!(recorder.state(), RecorderState::Open);
                let receipt = append(&mut recorder, terminal(terminal_type, previous));
                assert_eq!(receipt.sequence as usize, limit - 1);
                let boundary = close_boundary(recorder);
                assert_eq!(boundary.observed_count as usize, limit);
                assert_eq!(boundary.terminal_type, terminal_type);
            }
        }
    }

    #[test]
    fn failed_middle_receipt_is_excluded_from_intact_prefix() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 1)
            .unwrap();
        assert_eq!(recorder.operations().len(), 1);
        assert_eq!(
            recorder.finish(&hash).unwrap(),
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 1,
                observed_prefix_len: 1
            })
        );
    }

    #[test]
    fn failed_terminal_receipt_is_not_reported_as_a_durable_close() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        append(&mut recorder, middle(11, 10));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 11));
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 2)
            .unwrap();
        assert_eq!(recorder.operations().len(), 2);
        assert_eq!(
            recorder.finish(&hash).unwrap(),
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 2,
                observed_prefix_len: 2
            })
        );
    }

    #[test]
    fn torn_durable_suffix_is_discarded_and_prefix_cannot_exceed_sequence() {
        let mut recorder = normal_recorder();
        let operations = recorder.operations().to_vec();
        assert_eq!(
            recorder
                .mark_interrupted(InterruptionCause::RecorderStateTorn, 5)
                .unwrap_err()
                .kind,
            RecorderErrorKind::MalformedInput
        );
        assert_eq!(recorder.operations(), operations);
        assert_eq!(
            recorder.state(),
            RecorderState::Closed(ObservationClose::NormalRunEnd)
        );
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 1)
            .unwrap();
        assert_eq!(recorder.operations(), &operations[..1]);
        assert_eq!(
            recorder.finish(&hash).unwrap(),
            RecorderFinish::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 1,
                observed_prefix_len: 1
            })
        );
    }

    #[test]
    fn terminal_signer_roles_and_scope_are_enforced_before_append() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let wrong_signer = terminal(TERMINAL_RUN_END, 10);
        let wrong_signer = ObservedOperation {
            signer: DEVICE,
            ..wrong_signer
        };
        let error = recorder
            .append(wrong_signer, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::InvalidRunOperation,
                field: "signer",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);

        let mut foreign = middle(11, 10);
        foreign.op.run = [9; 16];
        let error = recorder
            .append(foreign, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::ScopeMismatch,
                field: "run",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
    }

    #[test]
    fn invalid_operation_type_and_view_link_mutants_are_refused_at_exact_position() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());

        let mut unknown = middle(11, 10);
        unknown.op_type = 99;
        let error = recorder
            .append(unknown, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::InvalidRunOperation,
                field: "op_type",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
        assert_eq!(recorder.state(), RecorderState::Open);

        let mut bad_end = terminal(TERMINAL_RUN_END, 10);
        bad_end.input_view = view(99);
        let error = recorder
            .append(bad_end, ObservationProvenance::LiveAppend)
            .unwrap_err();
        assert_eq!(
            error,
            RecorderError {
                kind: RecorderErrorKind::InvalidRunOperation,
                field: "input_view",
                position: 1,
            }
        );
        assert_eq!(recorder.len(), 1);
        assert_eq!(recorder.state(), RecorderState::Open);

        append(&mut recorder, middle(11, 10));
        append(&mut recorder, terminal(TERMINAL_RUN_END, 11));
        assert_eq!(close_boundary(recorder).observed_count, 3);
    }

    #[test]
    fn closed_but_torn_recorder_state_is_interrupted_before_sealing() {
        let mut recorder = normal_recorder();
        recorder
            .mark_interrupted(InterruptionCause::RecorderStateTorn, 4)
            .unwrap();
        assert_eq!(
            recorder.state(),
            RecorderState::Interrupted(InterruptedObservation {
                cause: InterruptionCause::RecorderStateTorn,
                position: 4,
                observed_prefix_len: 4,
            })
        );
        assert!(matches!(
            recorder.finish(&hash),
            Ok(RecorderFinish::Interrupted(_))
        ));
    }

    #[test]
    fn open_observation_cannot_be_finalized_as_closed_evidence() {
        let mut recorder = ObservedRunRecorder::new(config()).unwrap();
        append(&mut recorder, start());
        let error = recorder.finish(&hash).unwrap_err();
        assert_eq!(error.kind, RecorderErrorKind::ObservationOpen);
    }

    #[test]
    fn malformed_widths_and_hash_width_are_refused() {
        let mut bad_config = config();
        bad_config.grant = vec![1; 47];
        assert_eq!(
            ObservedRunRecorder::new(bad_config).unwrap_err().kind,
            RecorderErrorKind::MalformedInput
        );

        let recorder = normal_recorder();
        let error = recorder.finish(&|bytes| bytes.to_vec()).unwrap_err();
        assert_eq!(error.kind, RecorderErrorKind::HashWidthMismatch);
    }
}
