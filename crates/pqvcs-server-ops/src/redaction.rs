//! `redaction/v1` (task 1.37): a redaction authorization or regional status
//! record.
//!
//! ```text
//! tag(redaction/v1) + SH + CTX + ID(original) + U(originalSeq) + U(generation)
//! + U(phase) + U(reason) + B(region) + B(prevStatusDigest) + B(authDigestRef)
//! + U(observedCut) + L(D(copyID) || K(ackKey) || U(outcome) || B(ack))
//! ```
//!
//! Phases are 1 authorize, 2 intent, 3 partial, 4 held, 5 complete, 6 canceled
//! and 7 superseded. Reasons are 0 normal, 1 policy request, 2 hold, 3 storage
//! uncertainty, 4 superseded and 5 canceled. Copy outcomes are 0 registered,
//! 1 intent, 2 removed, 3 retained under hold, 4 missing and 5 error.
//!
//! The detached signatures are not part of this payload. The core computes no
//! signatures; [`Redaction::ack_input`] only constructs the exact input a copy
//! signer signs. Execution of destructive or status redaction is refused by the
//! core in M4 by decision D-03, so [`Redaction::admit`] checks the signed
//! header's profile and then always refuses admission.
//!
//! Wire table row 1.37; design "Regional deletion"; R 13.2-13.4.

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_n, put_u64, Ctx, Reader, RecordError, RecordErrorKind,
    SignedHeader, TypedId,
};

/// The exact tag, including the terminal NUL (19 bytes).
pub const TAG: &[u8] = b"pqvcs/redaction/v1\0";

const ACK_PREFIX: &[u8] = b"ord/copy/1\0";
const ROW_MIN_BYTES: usize = 84;

fn digest_width(bytes: &[u8]) -> bool {
    matches!(bytes.len(), 48 | 64)
}

fn region_ok(bytes: &[u8]) -> bool {
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|b| matches!(*b, b'a'..=b'z' | b'0'..=b'9' | b'-'))
}

/// One regional copy status row.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopyRow {
    /// Copy identifier.
    pub copy_id: [u8; 16],
    /// Key_ID expected to acknowledge the copy operation.
    pub ack_key: [u8; 48],
    /// Outcome discriminant, 0 to 5.
    pub outcome: u64,
    /// Copy-service acknowledgement; empty exactly for outcomes 0 and 1.
    pub ack: Vec<u8>,
}

impl CopyRow {
    fn read(r: &mut Reader<'_>) -> Result<Self, RecordError> {
        let copy_id = r.d()?;
        let ack_key = r.k()?;
        let outcome = r.u64_range(0, 5)?;
        let ack = r.b()?;
        if matches!(outcome, 0 | 1) {
            if !ack.bytes.is_empty() {
                return Err(RecordError::new(RecordErrorKind::InvalidValue, ack.start));
            }
        } else if ack.bytes.is_empty() {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                ack.prefix(),
            ));
        }
        Ok(Self {
            copy_id,
            ack_key,
            outcome,
            ack: ack.bytes.to_vec(),
        })
    }

    fn write(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        put_b(out, &self.copy_id)?;
        put_b(out, &self.ack_key)?;
        put_u64(out, self.outcome);
        put_b(out, &self.ack)
    }
}

/// A decoded `redaction/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Redaction {
    /// Signed header of the role package.
    pub header: SignedHeader,
    /// Scope of the redaction entry.
    pub ctx: Ctx,
    /// Original object to redact.
    pub original: TypedId,
    /// Sequence number of the original object.
    pub original_seq: u64,
    /// Redaction generation.
    pub generation: u64,
    /// Phase discriminant, 1 to 7.
    pub phase: u64,
    /// Reason discriminant, 0 to 5.
    pub reason: u64,
    /// Region tag, ASCII `[a-z0-9-]{2,32}`.
    pub region: Vec<u8>,
    /// Previous status digest; empty only in phase 1, otherwise 48 or 64 bytes.
    pub prev_status_digest: Vec<u8>,
    /// Digest of the phase-minus-one payload; empty exactly in phase 1.
    pub auth_digest_ref: Vec<u8>,
    /// Log cut observed by the regional status service.
    pub observed_cut: u64,
    /// Copy rows sorted strictly by encoded bytes and unique.
    pub copy_rows: Vec<CopyRow>,
    /// Offset of the first byte of the phase `U`, used in transition refusals.
    pub phase_offset: usize,
}

impl Redaction {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx = r.ctx()?;
        let original = r.id()?;
        let original_seq = r.u64()?;
        let generation = r.u64()?;
        let phase_offset = r.pos();
        let phase = r.u64_range(1, 7)?;
        let reason = r.u64_range(0, 5)?;

        let region = r.b()?;
        if !region_ok(region.bytes) {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                region.start,
            ));
        }

        let prev_status = r.b()?;
        if prev_status.bytes.is_empty() {
            if phase != 1 {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    prev_status.prefix(),
                ));
            }
        } else if !digest_width(prev_status.bytes) {
            return Err(RecordError::new(
                RecordErrorKind::Malformed,
                prev_status.prefix(),
            ));
        }

        let auth_ref = r.b()?;
        if phase == 1 {
            if !auth_ref.bytes.is_empty() {
                return Err(RecordError::new(
                    RecordErrorKind::InvalidValue,
                    auth_ref.start,
                ));
            }
        } else if auth_ref.bytes.is_empty() {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                auth_ref.prefix(),
            ));
        } else if !digest_width(auth_ref.bytes) {
            return Err(RecordError::new(
                RecordErrorKind::Malformed,
                auth_ref.prefix(),
            ));
        }

        let observed_cut = r.u64()?;
        let row_count = r.count(ROW_MIN_BYTES)?;
        let mut copy_rows = Vec::new();
        let mut previous: Option<Vec<u8>> = None;
        for _ in 0..row_count {
            let row_at = r.pos();
            let row = CopyRow::read(&mut r)?;
            let mut encoded = Vec::new();
            row.write(&mut encoded)?;
            if let Some(prev) = previous.as_ref() {
                if prev >= &encoded {
                    return Err(RecordError::new(RecordErrorKind::InvalidValue, row_at));
                }
            }
            previous = Some(encoded);
            copy_rows.push(row);
        }
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            original,
            original_seq,
            generation,
            phase,
            reason,
            region: region.bytes.to_vec(),
            prev_status_digest: prev_status.bytes.to_vec(),
            auth_digest_ref: auth_ref.bytes.to_vec(),
            observed_cut,
            copy_rows,
            phase_offset,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.original)?;
        put_u64(&mut out, self.original_seq);
        put_u64(&mut out, self.generation);
        put_u64(&mut out, self.phase);
        put_u64(&mut out, self.reason);
        put_b(&mut out, &self.region)?;
        put_b(&mut out, &self.prev_status_digest)?;
        put_b(&mut out, &self.auth_digest_ref)?;
        put_u64(&mut out, self.observed_cut);
        put_n(&mut out, self.copy_rows.len())?;
        for row in &self.copy_rows {
            row.write(&mut out)?;
        }
        Ok(out)
    }

    /// Admission: an inactive profile is refused by the signed header. Even an
    /// active profile is not admitted in M4 because destructive/status execution
    /// is refused by core decision D-03.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        self.header.admit(active)?;
        Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
    }

    /// Checks a lifecycle transition from `prev_phase` (`None` means Live) to
    /// this record's phase. Terminal phases 5, 6 and 7 are immutable.
    pub fn check_transition(&self, prev_phase: Option<u64>) -> Result<(), RecordError> {
        let allowed = match prev_phase {
            None => self.phase == 1,
            Some(1) => matches!(self.phase, 2 | 4 | 6 | 7),
            Some(2) => matches!(self.phase, 3..=5),
            Some(3) => matches!(self.phase, 2 | 4 | 5 | 6 | 7),
            Some(4) => matches!(self.phase, 3 | 6 | 7),
            _ => false,
        };
        if allowed {
            Ok(())
        } else {
            Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                self.phase_offset.saturating_add(7),
            ))
        }
    }

    /// Builds the exact `ord/copy/1` signing input for one copy row. The row
    /// index is zero-based; an absent row is `InvalidValue` at offset 0.
    pub fn ack_input(&self, row: usize, intent_header: &TypedId) -> Result<Vec<u8>, RecordError> {
        let Some(copy) = self.copy_rows.get(row) else {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, 0));
        };
        let mut out = Vec::from(ACK_PREFIX);
        self.header.encode(&mut out)?;
        self.ctx.encode(&mut out)?;
        put_id(&mut out, &self.original)?;
        put_u64(&mut out, self.generation);
        put_b(&mut out, &copy.copy_id)?;
        put_id(&mut out, intent_header)?;
        put_u64(&mut out, self.observed_cut);
        put_u64(&mut out, copy.outcome);
        put_b(&mut out, &self.region)?;
        Ok(out)
    }
}
