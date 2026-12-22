//! `holdsubject/v1` (task 1.29): the server-generated subject of a hold.
//!
//! ```text
//! tag(holdsubject/v1) + CTX + D(request) + ID(candidate) + ID(main) + ID(resultTree)
//!   + ID(policy) + U(generation) + U(reason) + U(deadlineMs) + L(ID(evidence))
//! ```
//!
//! Reason is 1 to 11 as in `policyreceipt/v1` (0, normal, is not a hold).
//! The subject is generated and unsigned: it has no signed header, it is never
//! a direct user vote, and a client-supplied subject is refused by
//! [`HoldSubject::admit`]. It binds the evaluated signed candidate. If the
//! candidate or generation changes the subject is no longer current
//! ([`HoldSubject::check_current`]): a new request is needed and old votes are
//! not reused.
//!
//! Wire table row 1.29; design.md "Core dictionary" and "Worked hold and vote
//! delta". With SHA-384 identifiers, an empty repo scope and an empty evidence
//! list the field offsets are `0,21,109,129,191,253,315,377,385,393,401` and
//! the record ends at 405.

use crate::policy_receipt::Provenance;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_u64, Ctx, Reader, RecordError,
    RecordErrorKind, TypedId,
};

/// The exact tag, including the terminal NUL (21 bytes).
pub const TAG: &[u8] = b"pqvcs/holdsubject/v1\0";

/// A decoded `holdsubject/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HoldSubject {
    /// Scope of the hold.
    pub ctx: Ctx,
    /// Request the hold belongs to.
    pub request: [u8; 16],
    /// Signed candidate preimage ID, required even for a held candidate.
    pub candidate: TypedId,
    /// Main at evaluation.
    pub main: TypedId,
    /// Result tree evaluated.
    pub result_tree: TypedId,
    /// Policy in force.
    pub policy: TypedId,
    /// Hold generation.
    pub generation: u64,
    /// 1 to 11, why the hold opened.
    pub reason: u64,
    /// Deadline in milliseconds.
    pub deadline_ms: u64,
    /// Evidence IDs, sorted and unique.
    pub evidence: Vec<TypedId>,
}

impl HoldSubject {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let ctx = r.ctx()?;
        let request = r.d()?;
        let candidate = r.id()?;
        let main = r.id()?;
        let result_tree = r.id()?;
        let policy = r.id()?;
        let generation = r.u64()?;
        let reason = r.u64_range(1, 11)?;
        let deadline_ms = r.u64()?;
        let evidence = r.id_list(false)?;
        r.finish()?;
        Ok(Self {
            ctx,
            request,
            candidate,
            main,
            result_tree,
            policy,
            generation,
            reason,
            deadline_ms,
            evidence,
        })
    }

    fn prefix_len(&self) -> Result<usize, RecordError> {
        let mut out = Vec::from(TAG);
        self.ctx.encode(&mut out)?;
        put_b(&mut out, &self.request)?;
        Ok(out.len())
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.ctx.encode(&mut out)?;
        put_b(&mut out, &self.request)?;
        put_id(&mut out, &self.candidate)?;
        put_id(&mut out, &self.main)?;
        put_id(&mut out, &self.result_tree)?;
        put_id(&mut out, &self.policy)?;
        put_u64(&mut out, self.generation);
        put_u64(&mut out, self.reason);
        put_u64(&mut out, self.deadline_ms);
        put_id_list(&mut out, &self.evidence)?;
        Ok(out)
    }

    /// Admission: only a server-generated subject is admitted.
    pub fn admit(&self, provenance: Provenance) -> Result<(), RecordError> {
        match provenance {
            Provenance::Generated => Ok(()),
            Provenance::ClientSupplied => Err(RecordError::client_supplied()),
        }
    }

    /// The subject is valid only for the candidate and generation it was built
    /// for. A changed candidate is `ScopeMismatch` at the candidate's first
    /// content byte; a changed generation is `ScopeMismatch` at the last byte
    /// of the generation.
    pub fn check_current(&self, candidate: &TypedId, generation: u64) -> Result<(), RecordError> {
        let candidate_at = self.prefix_len()?;
        if self.candidate != *candidate {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                candidate_at.saturating_add(4),
            ));
        }
        if self.generation != generation {
            let mut out = Vec::new();
            for id in [&self.candidate, &self.main, &self.result_tree, &self.policy] {
                put_id(&mut out, id)?;
            }
            let at = candidate_at.saturating_add(out.len()).saturating_add(7);
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, at));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-13/AT-C11: holdsubject/v1 positive and single-field negatives

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("ctx", e::ctx(2)),
            ("request", e::d(5)),
            ("candidate", e::id384(6)),
            ("main", e::id384(7)),
            ("tree", e::id384(8)),
            ("policy", e::id384(9)),
            ("generation", e::u(3)),
            ("reason", e::u(2)),
            ("deadline", e::u(1_000)),
            ("evidence", e::list(&[e::id384(1), e::id384(2)])),
        ])
    }
    fn fail(kind: RecordErrorKind, offset: usize) -> Result<HoldSubject, RecordError> {
        Err(RecordError::new(kind, offset))
    }
    fn dec(p: &Parts) -> Result<HoldSubject, RecordError> {
        HoldSubject::decode(&p.bytes())
    }

    #[test]
    fn positive_case_matches_the_design_offsets_and_roundtrips() {
        let p = parts();
        assert_eq!(TAG.len(), 21);
        let offsets: Vec<usize> = [
            "tag",
            "ctx",
            "request",
            "candidate",
            "main",
            "tree",
            "policy",
            "generation",
            "reason",
            "deadline",
            "evidence",
        ]
        .iter()
        .map(|n| p.at(n))
        .collect();
        assert_eq!(
            offsets,
            [0, 21, 109, 129, 191, 253, 315, 377, 385, 393, 401]
        );
        let empty = p.with("evidence", e::list(&[]));
        assert_eq!(empty.bytes().len(), 405);
        for q in [&p, &empty] {
            let subject = dec(q).unwrap();
            assert_eq!(subject.encode().unwrap(), q.bytes());
        }
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/holdsubject/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 17]), e::d(4), e::u(2)].concat();
        assert_eq!(
            dec(&p.with("ctx", bad_ctx)),
            fail(RecordErrorKind::Malformed, 61)
        );
        assert_eq!(
            dec(&p.with("request", e::b(&[5; 15]))),
            fail(RecordErrorKind::Malformed, 109)
        );
        // each ID field: an unknown algorithm name and a wrong digest width
        for name in ["candidate", "main", "tree", "policy"] {
            let at = p.at(name);
            let bad_alg = [e::b(b"sha256"), e::b(&[1; 32])].concat();
            assert_eq!(
                dec(&p.with(name, bad_alg)),
                fail(RecordErrorKind::InvalidValue, at + 4),
                "{name}"
            );
            let bad_width = [e::b(b"sha384"), e::b(&[1; 47])].concat();
            assert_eq!(
                dec(&p.with(name, bad_width)),
                fail(RecordErrorKind::Malformed, at + 10),
                "{name}"
            );
        }
        // reason 0 is not a hold; 12 is out of range
        for reason in [0u64, 12] {
            assert_eq!(
                dec(&p.with("reason", e::u(reason))),
                fail(RecordErrorKind::InvalidValue, 385 + 7)
            );
        }
        for reason in 1..=11 {
            assert!(dec(&p.with("reason", e::u(reason))).is_ok());
        }
        // evidence unsorted, duplicate, count beyond the input
        let item = e::id384(1).len();
        for list in [
            vec![e::id384(2), e::id384(1)],
            vec![e::id384(1), e::id384(1)],
        ] {
            assert_eq!(
                dec(&p.with("evidence", e::list(&list))),
                fail(RecordErrorKind::InvalidValue, 401 + 4 + item)
            );
        }
        assert_eq!(
            dec(&p.with("evidence", vec![0xff; 4])),
            fail(RecordErrorKind::Malformed, 401)
        );
        let mut t = p.bytes();
        t.push(0);
        assert_eq!(
            HoldSubject::decode(&t),
            fail(RecordErrorKind::TrailingBytes, t.len() - 1)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = HoldSubject::decode(&ok[..cut]).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn a_client_supplied_subject_is_never_admitted() {
        let subject = dec(&parts()).unwrap();
        assert_eq!(subject.admit(Provenance::Generated), Ok(()));
        assert_eq!(
            subject.admit(Provenance::ClientSupplied),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
    }

    #[test]
    fn a_changed_candidate_or_generation_makes_the_subject_invalid() {
        let subject = dec(&parts()).unwrap();
        assert_eq!(subject.check_current(&subject.candidate.clone(), 3), Ok(()));
        let other = TypedId {
            digest: vec![0xee; 48],
            ..subject.candidate.clone()
        };
        assert_eq!(
            subject.check_current(&other, 3),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 133))
        );
        assert_eq!(
            subject.check_current(&subject.candidate, 4),
            Err(RecordError::new(RecordErrorKind::ScopeMismatch, 377 + 7))
        );
    }
}
