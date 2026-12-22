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

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::MAX_RECORD_BYTES;
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-13/AT-C11: agentrun/v1 positive and single-field negatives

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo: [3; 16],
            native: HashAlg::Sha384,
        }
    }

    fn expect512() -> Expect {
        Expect {
            native: HashAlg::Sha512,
            ..expect()
        }
    }

    fn op(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn op64(fill: u8) -> Vec<u8> {
        vec![fill; 64]
    }

    fn id512(fill: u8) -> Vec<u8> {
        [e::b(b"sha512"), e::b(&[fill; 64])].concat()
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            (
                "ctx",
                [e::d(1), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat(),
            ),
            ("kind", e::u(3)),
            ("run", e::d(5)),
            ("grant", e::b(&op(7))),
            ("start", e::b(&op(10))),
            ("terminal", e::b(&op(13))),
            ("terminalType", e::u(7)),
            ("count", e::u(4)),
            ("digest", e::b(&op(14))),
            ("view", e::id384(9)),
        ])
    }

    fn parts512() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            (
                "ctx",
                [e::d(1), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat(),
            ),
            ("kind", e::u(3)),
            ("run", e::d(5)),
            ("grant", e::b(&op64(7))),
            ("start", e::b(&op64(10))),
            ("terminal", e::b(&op64(13))),
            ("terminalType", e::u(10)),
            ("count", e::u(4)),
            ("digest", e::b(&op64(14))),
            ("view", id512(9)),
        ])
    }

    fn dec(p: &Parts) -> Result<AgentRun, RecordError> {
        AgentRun::decode(&p.bytes(), &expect())
    }

    fn fail<T>(kind: RecordErrorKind, offset: usize) -> Result<T, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    fn b_len(len: u32, bytes: &[u8]) -> Vec<u8> {
        [len.to_be_bytes().to_vec(), bytes.to_vec()].concat()
    }

    #[test]
    fn positive_cases_roundtrip_byte_for_byte() {
        let p = parts();
        assert_eq!(TAG.len(), 18);
        for q in [
            p.clone(),
            p.with("terminalType", e::u(10)),
            p.with("sh", e::sh_default()),
        ] {
            let decoded = dec(&q).unwrap();
            assert_eq!(decoded.encode().unwrap(), q.bytes());
        }

        let p512 = parts512();
        let decoded = AgentRun::decode(&p512.bytes(), &expect512()).unwrap();
        assert_eq!(decoded.encode().unwrap(), p512.bytes());
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error_and_offset() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/agentrun/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );

        let mut bad_profile = e::sh_strict();
        bad_profile[4] ^= 1;
        assert_eq!(
            dec(&p.with("sh", bad_profile)),
            fail(RecordErrorKind::InvalidValue, p.at("sh") + 4)
        );

        let bad_repo_width = [e::d(1), e::d(2), e::b(&[3; 17]), e::d(4), e::u(6)].concat();
        assert_eq!(
            dec(&p.with("ctx", bad_repo_width)),
            fail(RecordErrorKind::Malformed, p.at("ctx") + 40)
        );
        let wrong_domain = [e::d(8), e::d(2), e::b(&[3; 16]), e::d(4), e::u(6)].concat();
        assert_eq!(
            dec(&p.with("ctx", wrong_domain)),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 4)
        );
        let wrong_repo = [e::d(1), e::d(2), e::b(&[8; 16]), e::d(4), e::u(6)].concat();
        assert_eq!(
            dec(&p.with("ctx", wrong_repo)),
            fail(RecordErrorKind::ScopeMismatch, p.at("ctx") + 44)
        );

        for kind in [0u64, 1, 2, 4, u64::MAX] {
            assert_eq!(
                dec(&p.with("kind", e::u(kind))),
                fail(RecordErrorKind::NotEnabled, p.at("kind") + 7),
                "kind {kind}"
            );
        }

        for (field, bad) in [
            ("run", e::b(&[5; 15])),
            ("grant", e::b(&[7; 47])),
            ("start", e::b(&[10; 49])),
            ("terminal", e::b(&[13; 0])),
            ("digest", e::b(&[14; 64])),
        ] {
            assert_eq!(
                dec(&p.with(field, bad)),
                fail(RecordErrorKind::Malformed, p.at(field)),
                "{field}"
            );
        }

        for terminal in [0u64, 1, 2, 3, 4, 6, 8, 11, u64::MAX] {
            assert_eq!(
                dec(&p.with("terminalType", e::u(terminal))),
                fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7),
                "terminalType {terminal}"
            );
        }

        let bad_view_alg = [e::b(b"sha256"), e::b(&[9; 32])].concat();
        assert_eq!(
            dec(&p.with("view", bad_view_alg)),
            fail(RecordErrorKind::InvalidValue, p.at("view") + 4)
        );
        let bad_view_width = [e::b(b"sha384"), e::b(&[9; 64])].concat();
        assert_eq!(
            dec(&p.with("view", bad_view_width)),
            fail(RecordErrorKind::Malformed, p.at("view") + 10)
        );

        let mut trailing = p.bytes();
        let end = trailing.len();
        trailing.push(0);
        assert_eq!(
            AgentRun::decode(&trailing, &expect()),
            fail(RecordErrorKind::TrailingBytes, end)
        );
    }

    #[test]
    fn terminal_close_reason_is_not_a_terminal_outcome() {
        let p = parts();
        assert_eq!(TERMINAL_RUN_END, 7);
        assert_eq!(TERMINAL_RUN_CLOSED, 10);

        // Hypothetical success/failure/partial/unknown outcome numbers are not
        // close reasons and are invalid in terminalType.
        for outcome in [1u64, 2, 3, 4] {
            assert_eq!(
                dec(&p.with("terminalType", e::u(outcome))),
                fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7)
            );
        }

        // There is no trailing terminalOutcome field in kind 3. Appending one
        // is non-canonical trailing data, not a second interpretation.
        let mut with_outcome = p.bytes();
        let end = with_outcome.len();
        with_outcome.extend_from_slice(&e::u(1));
        assert_eq!(
            AgentRun::decode(&with_outcome, &expect()),
            fail(RecordErrorKind::TrailingBytes, end)
        );
    }

    #[test]
    fn length_prefixes_are_checked_before_allocating() {
        let p = parts();
        for field in ["grant", "start", "terminal", "digest"] {
            assert_eq!(
                dec(&p.with(field, b_len(u32::MAX, b""))),
                fail(RecordErrorKind::Malformed, p.at(field)),
                "{field}"
            );
        }
        let bad_view_digest = [e::b(b"sha384"), b_len(u32::MAX, b"")].concat();
        assert_eq!(
            dec(&p.with("view", bad_view_digest)),
            fail(RecordErrorKind::Malformed, p.at("view") + 10)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = AgentRun::decode(&ok[..cut], &expect()).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn an_oversized_record_is_malformed_at_zero() {
        let mut bytes = parts().bytes();
        bytes.resize(MAX_RECORD_BYTES + 1, 0);
        assert_eq!(
            AgentRun::decode(&bytes, &expect()),
            fail(RecordErrorKind::Malformed, 0)
        );
    }

    #[test]
    fn admission_refuses_inactive_profiles_and_never_promotes_them() {
        let p = parts();
        let strict = dec(&p).unwrap();
        assert_eq!(
            strict.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        assert_eq!(
            strict.admit(&ProfileSet::singleton(Profile::Default)),
            fail(RecordErrorKind::NotEnabled, p.at("sh") + 4)
        );

        let default_parts = p.with("sh", e::sh_default());
        let default = dec(&default_parts).unwrap();
        assert_eq!(
            default.admit(&ProfileSet::singleton(Profile::Default)),
            Ok(())
        );
        assert_eq!(
            default.admit(&ProfileSet::singleton(Profile::Strict)),
            fail(RecordErrorKind::NotEnabled, default_parts.at("sh") + 4)
        );
    }

    #[test]
    fn encoder_refuses_noncanonical_public_fields() {
        let p = parts();
        let valid = dec(&p).unwrap();

        let mut bad = valid.clone();
        bad.grant = vec![7; 47];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("grant"))
        );

        let mut bad = valid.clone();
        bad.start_op = vec![10; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("start"))
        );

        let mut bad = valid.clone();
        bad.terminal_op = vec![13; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("terminal"))
        );

        let mut bad = valid.clone();
        bad.terminal_type = 1;
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::InvalidValue, p.at("terminalType") + 7)
        );

        let mut bad = valid.clone();
        bad.order_digest = vec![14; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("digest"))
        );

        let mut bad = valid;
        bad.final_view.digest = vec![9; 64];
        assert_eq!(
            bad.encode(),
            fail(RecordErrorKind::Malformed, p.at("view") + 10)
        );
    }

    #[test]
    fn consumption_key_binds_the_exact_domain_repo_run_grant_and_terminal() {
        let record = dec(&parts()).unwrap();
        let expected = [
            e::d(1),
            e::d(3),
            e::d(5),
            e::b(b"sha384"),
            e::b(&op(7)),
            e::b(b"sha384"),
            e::b(&op(13)),
        ]
        .concat();
        let key = record.consumption_key(HashAlg::Sha384).unwrap();
        assert_eq!(key, expected);

        let mut wrong_run = record.clone();
        wrong_run.run[0] ^= 1;
        assert_ne!(wrong_run.consumption_key(HashAlg::Sha384).unwrap(), key);
        let mut wrong_grant = record.clone();
        wrong_grant.grant[0] ^= 1;
        assert_ne!(wrong_grant.consumption_key(HashAlg::Sha384).unwrap(), key);
        let mut wrong_terminal = record.clone();
        wrong_terminal.terminal_op[0] ^= 1;
        assert_ne!(
            wrong_terminal.consumption_key(HashAlg::Sha384).unwrap(),
            key
        );

        let mut bad = record.clone();
        bad.grant.pop();
        assert_eq!(
            bad.consumption_key(HashAlg::Sha384),
            fail(RecordErrorKind::Malformed, 0)
        );
        let mut no_repo = record;
        no_repo.ctx.repo = None;
        assert_eq!(
            no_repo.consumption_key(HashAlg::Sha384),
            fail(RecordErrorKind::ScopeMismatch, 0)
        );
    }
}
