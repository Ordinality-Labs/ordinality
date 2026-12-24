//! `agentrun/v1` (task 1.41): the core kind-3 closed-run boundary grammar.
//!
//! ```text
//! tag(pqvcs/agentrun/v1) || SH(device) || CTX || U(kind=3) || D(run)
//! || B(grantID) || B(startOp) || B(terminalOp) || U(terminalType)
//! || U(observedCount) || B(orderDigest) || ID(finalView)
//! ```
//!
//! Wire table row 1.41. Kind 3 is the only M4 core kind and is a signed
//! summary attachment, never an entry. Extended kinds are companion-gated; no
//! signed capability manifest exists in this core, so this decoder refuses every
//! other kind as `NotEnabled`. No terminal outcome is encoded here:
//! `terminalType` is the close reason, 7 (agent `RUN_END`) or 10 (device
//! `RUN_CLOSED`). Success, failure and partial outcomes
//! are separate extended companion semantics and never overwrite or reinterpret
//! this field.
//!
//! `run` is the exact 16-byte run identifier. `grantID`, `startOp`,
//! `terminalOp` and `orderDigest` are exact native-hash-width byte strings
//! (assumption shared with the E5 summary: the table says `B`, and the log's
//! native hash fixes the width). Matching is byte for byte: no prefix matching,
//! case folding, sorting or wildcarding. `orderDigest` is the native hash of
//! `L(B(opID))` in exact execution order, start and terminal included.
//!
//! [`AgentRun::consumption_key`] encodes the canonical closed-run consumption
//! key `D(domain) || D(repo) || D(run) || ID(grant) || ID(terminalOp)`. The
//! codec does not mutate or allocate consumption state: atomic consumption and
//! the HTTP 409 `RunAlreadyConsumed` state error belong to the server reducer.
//!
//! Signature verification, observer-device enrollment, role qualification and
//! run consumption are outside this codec. [`AgentRun::admit`] is only the
//! profile gate: an inactive signed-header profile is refused, and an active
//! profile is not by itself proof that the signer was an enrolled observer.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_u64, Ctx, HashAlg, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// Exact tag, including the terminal NUL (18 bytes).
pub const TAG: &[u8] = b"pqvcs/agentrun/v1\0";
/// The only core kind.
pub const KIND_BOUNDARY: u64 = 3;
/// Agent `RUN_END`; a close reason, not a terminal outcome.
pub const TERMINAL_RUN_END: u64 = 7;
/// Device `RUN_CLOSED`; a close reason, not a terminal outcome.
pub const TERMINAL_RUN_CLOSED: u64 = 10;

/// What the verifier pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository named by `CTX`.
    pub repo: [u8; 16],
    /// Native hash; fixes the width of every grant, op ID and digest.
    pub native: HashAlg,
}

/// A decoded kind-3 `agentrun/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentRun {
    /// Observer device's signed header.
    pub signed_header: SignedHeader,
    /// Scope.
    pub ctx: Ctx,
    /// Exact run identifier.
    pub run: [u8; 16],
    /// Exact grant Entry_ID digest bytes.
    pub grant: Vec<u8>,
    /// First observed op.
    pub start_op: Vec<u8>,
    /// Terminal op.
    pub terminal_op: Vec<u8>,
    /// Close reason: 7 (`RUN_END`) or 10 (`RUN_CLOSED`), never an outcome.
    pub terminal_type: u64,
    /// Number of ops observed, start and terminal included.
    pub observed_count: u64,
    /// Native hash of `L(B(opID))` in execution order.
    pub order_digest: Vec<u8>,
    /// Final view.
    pub final_view: TypedId,
}

fn known_native_width(width: usize) -> bool {
    [HashAlg::Sha384, HashAlg::Sha512]
        .into_iter()
        .any(|alg| alg.width() == width)
}

impl AgentRun {
    /// Decodes exactly one payload against the verifier's pins.
    pub fn decode(input: &[u8], expect: &Expect) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let signed_header = r.signed_header()?;
        let ctx_at = r.pos();
        let ctx = r.ctx()?;
        if ctx.domain != expect.domain {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                ctx_at.saturating_add(4),
            ));
        }
        if ctx.repo != Some(expect.repo) {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                ctx_at.saturating_add(44),
            ));
        }
        let kind_at = r.pos();
        if r.u64()? != KIND_BOUNDARY {
            return Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                kind_at.saturating_add(7),
            ));
        }
        let run = r.d()?;
        let width = expect.native.width();
        let grant = r.b_exact(width)?.bytes.to_vec();
        let start_op = r.b_exact(width)?.bytes.to_vec();
        let terminal_op = r.b_exact(width)?.bytes.to_vec();
        let terminal_type = r.u64_in(&[TERMINAL_RUN_END, TERMINAL_RUN_CLOSED])?;
        let observed_count = r.u64()?;
        let order_digest = r.b_exact(width)?.bytes.to_vec();
        let final_view = r.id()?;
        r.finish()?;
        Ok(Self {
            signed_header,
            ctx,
            run,
            grant,
            start_op,
            terminal_op,
            terminal_type,
            observed_count,
            order_digest,
            final_view,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    ///
    /// Public fields make a wrong close reason, inconsistent native
    /// widths or a wrongly-sized final-view digest constructible. Those are
    /// refused rather than emitted. The width is anchored at `grantID`, and
    /// `startOp`, `terminalOp` and `orderDigest` must match it exactly.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.signed_header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_u64(&mut out, KIND_BOUNDARY);
        put_b(&mut out, &self.run)?;

        let width = self.grant.len();
        if !known_native_width(width) {
            return Err(RecordError::new(RecordErrorKind::Malformed, out.len()));
        }
        put_b(&mut out, &self.grant)?;
        if self.start_op.len() != width {
            return Err(RecordError::new(RecordErrorKind::Malformed, out.len()));
        }
        put_b(&mut out, &self.start_op)?;
        if self.terminal_op.len() != width {
            return Err(RecordError::new(RecordErrorKind::Malformed, out.len()));
        }
        put_b(&mut out, &self.terminal_op)?;

        if !matches!(self.terminal_type, TERMINAL_RUN_END | TERMINAL_RUN_CLOSED) {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                out.len().saturating_add(7),
            ));
        }
        put_u64(&mut out, self.terminal_type);
        put_u64(&mut out, self.observed_count);

        if self.order_digest.len() != width {
            return Err(RecordError::new(RecordErrorKind::Malformed, out.len()));
        }
        put_b(&mut out, &self.order_digest)?;

        let digest_prefix = out
            .len()
            .saturating_add(4)
            .saturating_add(self.final_view.alg.name().len());
        if self.final_view.digest.len() != self.final_view.alg.width() {
            return Err(RecordError::new(RecordErrorKind::Malformed, digest_prefix));
        }
        put_id(&mut out, &self.final_view)?;
        Ok(out)
    }

    /// Admission: the observer device's profile must be active.
    ///
    /// This is deliberately only the profile gate. Signature verification,
    /// observer-device enrollment and role qualification are separate verifier
    /// responsibilities; an inactive profile is never admitted here.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        self.signed_header.admit(active)
    }

    /// Canonical closed-run consumption-key bytes for this decoded boundary.
    ///
    /// `native` is the log native hash used to wrap the exact grant and
    /// terminal-operation digests as `ID` values. A value that did not come
    /// from the strict decoder can be malformed; offset 0 is then used because
    /// there is no input byte string whose offset caused the mismatch. The
    /// returned bytes are only the key preimage. Atomic insertion, conflict
    /// detection and the `RunAlreadyConsumed` state error are server reducer
    /// responsibilities outside this pure codec.
    pub fn consumption_key(&self, native: HashAlg) -> Result<Vec<u8>, RecordError> {
        let width = native.width();
        if self.grant.len() != width || self.terminal_op.len() != width {
            return Err(RecordError::new(RecordErrorKind::Malformed, 0));
        }
        let Some(repo) = self.ctx.repo else {
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0));
        };
        let mut out = Vec::new();
        put_b(&mut out, &self.ctx.domain)?;
        put_b(&mut out, &repo)?;
        put_b(&mut out, &self.run)?;
        put_b(&mut out, native.name())?;
        put_b(&mut out, &self.grant)?;
        put_b(&mut out, native.name())?;
        put_b(&mut out, &self.terminal_op)?;
        Ok(out)
    }
}
