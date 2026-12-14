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

use crate::config::ProfileSet;
use crate::rec_codec::{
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Profile;
    use crate::rec_codec::{testenc as e, HashAlg};

    // Feature: m4-server-core, Property AT-13/AT-C11: redaction/v1 positive and single-field negatives

    /// A record laid out as named fields (local test helper; the shared
    /// `rec_codec.rs` belongs to the W3 lane).
    #[derive(Clone)]
    struct Parts(Vec<(&'static str, Vec<u8>)>);

    impl Parts {
        fn bytes(&self) -> Vec<u8> {
            self.0.iter().flat_map(|(_, v)| v.clone()).collect()
        }
        fn at(&self, name: &str) -> usize {
            self.0
                .iter()
                .take_while(|(n, _)| *n != name)
                .map(|(_, v)| v.len())
                .sum()
        }
        fn with(&self, name: &str, v: Vec<u8>) -> Parts {
            let mut p = self.clone();
            p.0.iter_mut().find(|(n, _)| *n == name).unwrap().1 = v;
            p
        }
    }

    fn row_raw(copy: Vec<u8>, key: Vec<u8>, outcome: u64, ack: &[u8]) -> Vec<u8> {
        [copy, key, e::u(outcome), e::b(ack)].concat()
    }

    fn row(copy: u8, outcome: u64, ack: &[u8]) -> Vec<u8> {
        row_raw(e::d(copy), e::k(copy), outcome, ack)
    }

    fn rows() -> [Vec<u8>; 2] {
        [row(0x10, 0, b""), row(0x20, 2, b"x")]
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            ("ctx", e::ctx(3)),
            ("original", e::id384(6)),
            ("originalSeq", e::u(42)),
            ("generation", e::u(7)),
            ("phase", e::u(2)),
            ("reason", e::u(0)),
            ("region", e::b(b"eu-west-1")),
            ("prevStatusDigest", e::b(&[8; 48])),
            ("authDigestRef", e::b(&[9; 48])),
            ("observedCut", e::u(99)),
            ("copyRows", e::list(&rows())),
        ])
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<Redaction, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn dec(p: &Parts) -> Result<Redaction, RecordError> {
        Redaction::decode(&p.bytes())
    }

    #[test]
    fn positive_cases_roundtrip() {
        let p = parts();
        assert_eq!(TAG.len(), 19);
        let redaction = dec(&p).unwrap();
        assert_eq!(redaction.phase_offset, p.at("phase"));
        assert_eq!(redaction.encode().unwrap(), p.bytes());

        // phase 1 is the first authorization: both digest references are empty.
        let first = p
            .with("phase", e::u(1))
            .with("prevStatusDigest", e::b(b""))
            .with("authDigestRef", e::b(b""));
        let r = dec(&first).unwrap();
        assert_eq!(r.encode().unwrap(), first.bytes());

        // every reason and every outcome shape is accepted.
        for reason in 0..=5 {
            assert!(dec(&p.with("reason", e::u(reason))).is_ok());
        }
        let all_rows = [
            row(0x10, 0, b""),
            row(0x20, 1, b""),
            row(0x30, 2, b"x"),
            row(0x40, 3, b"x"),
            row(0x50, 4, b"x"),
            row(0x60, 5, b"x"),
        ];
        let q = p.with("copyRows", e::list(&all_rows));
        assert_eq!(dec(&q).unwrap().encode().unwrap(), q.bytes());
        // an empty copy-rows list is grammatical.
        assert!(dec(&p.with("copyRows", e::list(&[]))).is_ok());
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        // tag
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/redaction/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        // SH: unknown profile at its first content byte.
        let mut bad_sh = e::sh_strict();
        bad_sh[4] ^= 1;
        assert_eq!(
            dec(&p.with("sh", bad_sh)),
            fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
        );
        // CTX repo of 15 bytes: after D(domain) + D(journal).
        let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 15]), e::d(4), e::u(3)].concat();
        let q = p.with("ctx", bad_ctx);
        assert_eq!(dec(&q), fail(RecordErrorKind::Malformed, q.at("ctx") + 40));
        // original: unknown algorithm and digest width of the other algorithm.
        let bad_alg = [e::b(b"md5"), e::b(&[6; 48])].concat();
        let q = p.with("original", bad_alg);
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("original") + 4)
        );
        let bad_width = [e::b(b"sha512"), e::b(&[6; 48])].concat();
        let q = p.with("original", bad_width);
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::Malformed, q.at("original") + 10)
        );
        // phase and reason out of range, at the last byte of the U.
        for phase in [0u64, 8] {
            let q = p.with("phase", e::u(phase));
            assert_eq!(
                dec(&q),
                fail(RecordErrorKind::InvalidValue, q.at("phase") + 7)
            );
        }
        let q = p.with("reason", e::u(6));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("reason") + 7)
        );
        // region: empty, one byte, too long or a bad character.
        for bad_region in [
            e::b(b""),
            e::b(b"x"),
            e::b(&[b'a'; 33]),
            e::b(b"Bad-region"),
        ] {
            let q = p.with("region", bad_region);
            assert_eq!(
                dec(&q),
                fail(RecordErrorKind::InvalidValue, q.at("region") + 4)
            );
        }
        // prevStatusDigest: empty outside phase 1, or a nonempty wrong width.
        let q = p.with("prevStatusDigest", e::b(b""));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("prevStatusDigest"))
        );
        let q = p.with("prevStatusDigest", e::b(&[8; 47]));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::Malformed, q.at("prevStatusDigest"))
        );
        // authDigestRef: empty outside phase 1, wrong width, or nonempty in phase 1.
        let q = p.with("authDigestRef", e::b(b""));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("authDigestRef"))
        );
        let q = p.with("authDigestRef", e::b(&[9; 47]));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::Malformed, q.at("authDigestRef"))
        );
        let q = p
            .with("phase", e::u(1))
            .with("prevStatusDigest", e::b(b""))
            .with("authDigestRef", e::b(&[9; 48]));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("authDigestRef") + 4)
        );
        // In phase 1 every nonempty authDigestRef is invalid, even one whose
        // length would also be the wrong digest width in a later phase.
        let q = p
            .with("phase", e::u(1))
            .with("prevStatusDigest", e::b(b""))
            .with("authDigestRef", e::b(&[9; 47]));
        assert_eq!(
            dec(&q),
            fail(RecordErrorKind::InvalidValue, q.at("authDigestRef") + 4)
        );
    }

    #[test]
    fn copy_row_negatives_assert_the_exact_error() {
        let p = parts();
        let rows_at = p.at("copyRows");
        let row_at = rows_at + 4;
        // copyID width (D) and ackKey width (K) are malformed at their N prefixes.
        let bad_d = e::list(&[row_raw(e::b(&[0x10; 15]), e::k(0x10), 0, b"x")]);
        assert_eq!(
            dec(&p.with("copyRows", bad_d)),
            fail(RecordErrorKind::Malformed, row_at)
        );
        let bad_k = e::list(&[row_raw(e::d(0x10), e::b(&[0x10; 47]), 0, b"x")]);
        assert_eq!(
            dec(&p.with("copyRows", bad_k)),
            fail(RecordErrorKind::Malformed, row_at + 20)
        );
        // outcome outside 0..=5, at the last byte of the U.
        let bad_outcome = e::list(&[row(0x10, 6, b"x")]);
        assert_eq!(
            dec(&p.with("copyRows", bad_outcome)),
            fail(RecordErrorKind::InvalidValue, row_at + 79)
        );
        // outcomes 0/1 must have empty acks; outcomes 2..5 must not.
        let nonempty = e::list(&[row(0x10, 0, b"x")]);
        assert_eq!(
            dec(&p.with("copyRows", nonempty)),
            fail(RecordErrorKind::InvalidValue, row_at + 84)
        );
        let empty = e::list(&[row(0x10, 2, b"")]);
        assert_eq!(
            dec(&p.with("copyRows", empty)),
            fail(RecordErrorKind::InvalidValue, row_at + 80)
        );
        // an ack length beyond the row/input is malformed at its N prefix.
        let mut bad_ack_len = row(0x10, 2, b"");
        let n = bad_ack_len.len();
        bad_ack_len[n - 4..].copy_from_slice(&9u32.to_be_bytes());
        assert_eq!(
            dec(&p.with("copyRows", e::list(&[bad_ack_len]))),
            fail(RecordErrorKind::Malformed, row_at + 80)
        );
        // rows must be strictly sorted and unique; error at the second row's first byte.
        let high = row(0x20, 2, b"x");
        let low = row(0x10, 0, b"");
        let unsorted = e::list(&[high.clone(), low]);
        assert_eq!(
            dec(&p.with("copyRows", unsorted)),
            fail(RecordErrorKind::InvalidValue, row_at + high.len())
        );
        let dup_row = row(0x10, 0, b"");
        let duplicate = e::list(&[dup_row.clone(), dup_row.clone()]);
        assert_eq!(
            dec(&p.with("copyRows", duplicate)),
            fail(RecordErrorKind::InvalidValue, row_at + dup_row.len())
        );
        // count 0xffffffff with no items is malformed at the count prefix.
        assert_eq!(
            dec(&p.with("copyRows", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, rows_at)
        );
        // a count too high for the bytes present is malformed; too low leaves trailing bytes.
        let rs = rows();
        let mut too_high = 3u32.to_be_bytes().to_vec();
        too_high.extend(rs.concat());
        assert_eq!(
            dec(&p.with("copyRows", too_high)),
            fail(RecordErrorKind::Malformed, rows_at)
        );
        let mut too_low = 1u32.to_be_bytes().to_vec();
        too_low.extend(rs.concat());
        assert_eq!(
            dec(&p.with("copyRows", too_low)),
            fail(RecordErrorKind::TrailingBytes, row_at + rs[0].len())
        );
    }

    #[test]
    fn trailing_bytes_and_every_truncation_are_refused() {
        let p = parts();
        let mut trailing = p.bytes();
        trailing.push(0);
        assert_eq!(
            Redaction::decode(&trailing),
            fail(RecordErrorKind::TrailingBytes, trailing.len() - 1)
        );

        let ok = p.bytes();
        for cut in 0..ok.len() {
            let err = Redaction::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn admission_checks_profile_then_always_refuses_execution() {
        let p = parts();
        let redaction = dec(&p).unwrap();
        assert_eq!(
            redaction.admit(&ProfileSet::singleton(Profile::Default)),
            Err(RecordError::new(
                RecordErrorKind::NotEnabled,
                p.at("sh") + 4
            ))
        );
        assert_eq!(
            redaction.admit(&ProfileSet::singleton(Profile::Strict)),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
        assert_eq!(
            redaction.admit(&ProfileSet::all()),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }

    #[test]
    fn every_transition_pair_matches_the_allowed_graph() {
        let mut redaction = dec(&parts()).unwrap();
        for prev in [
            None,
            Some(1u64),
            Some(2),
            Some(3),
            Some(4),
            Some(5),
            Some(6),
            Some(7),
        ] {
            for next in 1..=7u64 {
                redaction.phase = next;
                let allowed = matches!(
                    (prev, next),
                    (None, 1)
                        | (Some(1), 2 | 4 | 6 | 7)
                        | (Some(2), 3..=5)
                        | (Some(3), 2 | 4 | 5 | 6 | 7)
                        | (Some(4), 3 | 6 | 7)
                );
                let expected = if allowed {
                    Ok(())
                } else {
                    Err(RecordError::new(
                        RecordErrorKind::InvalidValue,
                        redaction.phase_offset + 7,
                    ))
                };
                assert_eq!(
                    redaction.check_transition(prev),
                    expected,
                    "prev {prev:?} next {next}"
                );
            }
        }
    }

    #[test]
    fn ack_input_is_the_exact_copy_signing_input() {
        let redaction = dec(&parts()).unwrap();
        let intent = TypedId {
            alg: HashAlg::Sha384,
            digest: vec![0x51; 48],
        };
        for (row_index, copy, outcome) in [(0usize, 0x10u8, 0u64), (1, 0x20, 2)] {
            let expected = [
                b"ord/copy/1\0".to_vec(),
                e::sh_strict(),
                e::ctx(3),
                e::id384(6),
                e::u(7),
                e::d(copy),
                e::id384(0x51),
                e::u(99),
                e::u(outcome),
                e::b(b"eu-west-1"),
            ]
            .concat();
            assert_eq!(redaction.ack_input(row_index, &intent).unwrap(), expected);
        }
        assert_eq!(
            redaction.ack_input(2, &intent),
            Err(RecordError::new(RecordErrorKind::InvalidValue, 0))
        );
    }
}
