//! `release-manifest/v1` (task 1.31): one release on a channel.
//!
//! ```text
//! tag(release-manifest/v1) + SH + CTX + B(channel) + U(channelSeq) + B(previousManifest)
//!   + D(sourceRepo) + ID(sourceRevision) + B(tagEntry) + L(ID(evidence))
//!   + L(B(name) || ID(artifactDigest))
//! ```
//!
//! `channel` is ASCII `[a-z0-9._-]{1,64}`. `channelSeq` starts at 1 and each
//! release is exactly the previous plus one, so a channel never rolls back.
//! `previousManifest` is empty exactly when `channelSeq` is 1, otherwise the
//! encoded ID of the previous manifest payload. `tagEntry` is empty or an
//! encoded ID. Artifacts are sorted by name and unique.
//!
//! Promotion needs all of: an enrolled release-purpose F endorsement, a
//! separate detached release-root signature over `rootdigest/v2` purpose 4 of
//! these exact bytes, and the independent authorizers the signed pre-state
//! policy requires. The core has no crypto, so the verifier supplies what it
//! verified as [`ReleaseEvidence`] and [`ReleaseManifest::check_authorized`]
//! refuses anything short of that, including the same bytes signed by the wrong
//! root or under another purpose.
//!
//! Status `companion-gated` (wire table row 1.31, decision DW-04): the codec
//! encodes and decodes, but [`ReleaseManifest::admit`] refuses until the signed
//! capability manifest enables it. shortcut: no capability manifest exists in
//! the core yet, so callers pass `capability_enabled = false`.
//! Assumption: an artifact name is `[A-Za-z0-9._-]{1,255}`, not `.` or `..`.

use std::collections::BTreeSet;

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_u64, Ctx, Reader, RecordError,
    RecordErrorKind, SignedHeader, Span, TypedId,
};

/// The exact tag, including the terminal NUL (26 bytes).
pub const TAG: &[u8] = b"pqvcs/release-manifest/v1\0";
/// Largest channel name in bytes.
pub const MAX_CHANNEL_BYTES: usize = 64;
/// Largest artifact name in bytes.
pub const MAX_ARTIFACT_NAME_BYTES: usize = 255;
/// The `rootdigest/v2` purpose number for a release manifest.
pub const RELEASE_ROOT_PURPOSE: u64 = 4;

/// One released artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Artifact {
    /// Name, unique within the manifest.
    pub name: Vec<u8>,
    /// Artifact digest.
    pub digest: TypedId,
}

/// A decoded `release-manifest/v1` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseManifest {
    /// Signed header of the F endorsement key.
    pub header: SignedHeader,
    /// Scope.
    pub ctx: Ctx,
    /// Channel name.
    pub channel: Vec<u8>,
    /// 1, then previous + 1.
    pub channel_seq: u64,
    /// ID of the previous manifest payload, `None` at sequence 1.
    pub previous: Option<TypedId>,
    /// Source repository.
    pub source_repo: [u8; 16],
    /// Source revision.
    pub source_revision: TypedId,
    /// Optional tag entry.
    pub tag_entry: Option<TypedId>,
    /// Evidence IDs, sorted and unique.
    pub evidence: Vec<TypedId>,
    /// Artifacts sorted by name.
    pub artifacts: Vec<Artifact>,
}

/// The root signature a verifier found next to the manifest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RootSignatureFacts {
    /// `rootdigest/v2` purpose the signature covers.
    pub purpose: u64,
    /// Whether the signer is the externally pinned release root (not the log-issuance root).
    pub signer_is_release_root: bool,
    /// Whether the signed digest covers exactly these manifest bytes.
    pub covers_this_manifest: bool,
}

/// What the verifier established, for [`ReleaseManifest::check_authorized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReleaseEvidence {
    /// An enrolled release-purpose F endorsement verified over this manifest.
    pub f_endorsement_verified: bool,
    /// The detached release-root signature, if present.
    pub root_signature: Option<RootSignatureFacts>,
    /// Distinct independent release approvals verified at the pre-state.
    pub independent_approvals: u32,
    /// Approvals the signed pre-state policy requires.
    pub required_approvals: u32,
}

fn invalid(at: usize) -> RecordError {
    RecordError::new(RecordErrorKind::InvalidValue, at)
}

fn name_ok(name: &[u8], max: usize, allow_upper: bool) -> bool {
    (1..=max).contains(&name.len())
        && name != b"."
        && name != b".."
        && name.iter().all(|b| {
            b.is_ascii_lowercase()
                || b.is_ascii_digit()
                || matches!(b, b'.' | b'_' | b'-')
                || (allow_upper && b.is_ascii_uppercase())
        })
}

/// An optional ID carried as `B(empty)` or `B(encoded ID)`.
fn optional_id(span: Span<'_>) -> Result<Option<TypedId>, RecordError> {
    if span.bytes.is_empty() {
        return Ok(None);
    }
    let mut inner = Reader::within(span);
    let id = inner.id()?;
    inner.finish()?;
    Ok(Some(id))
}

fn put_optional_id(out: &mut Vec<u8>, id: Option<&TypedId>) -> Result<(), RecordError> {
    match id {
        None => put_b(out, &[]),
        Some(id) => {
            let mut inner = Vec::new();
            put_id(&mut inner, id)?;
            put_b(out, &inner)
        }
    }
}

impl ReleaseManifest {
    /// Decodes exactly one payload.
    pub fn decode(input: &[u8]) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let header = r.signed_header()?;
        let ctx = r.ctx()?;
        let channel = r.b_max(MAX_CHANNEL_BYTES)?;
        if !name_ok(channel.bytes, MAX_CHANNEL_BYTES, false) {
            return Err(invalid(channel.start));
        }
        let channel_seq = r.u64_range(1, u64::MAX)?;
        let previous_span = r.b()?;
        let previous = optional_id(previous_span)?;
        if previous.is_some() == (channel_seq == 1) {
            return Err(invalid(previous_span.start));
        }
        let source_repo = r.d()?;
        let source_revision = r.id()?;
        let tag_entry = optional_id(r.b()?)?;
        let evidence = r.id_list(false)?;
        let count = r.count(8)?;
        let mut artifacts: Vec<Artifact> = Vec::new();
        for _ in 0..count {
            let at = r.pos();
            let name = r.b_max(MAX_ARTIFACT_NAME_BYTES)?;
            if !name_ok(name.bytes, MAX_ARTIFACT_NAME_BYTES, true) {
                return Err(invalid(name.start));
            }
            let digest = r.id()?;
            if artifacts
                .last()
                .is_some_and(|p| p.name.as_slice() >= name.bytes)
            {
                return Err(invalid(at));
            }
            artifacts.push(Artifact {
                name: name.bytes.to_vec(),
                digest,
            });
        }
        r.finish()?;
        Ok(Self {
            header,
            ctx,
            channel: channel.bytes.to_vec(),
            channel_seq,
            previous,
            source_repo,
            source_revision,
            tag_entry,
            evidence,
            artifacts,
        })
    }

    fn encode_through_channel(&self, out: &mut Vec<u8>) -> Result<(), RecordError> {
        out.extend_from_slice(TAG);
        self.header.encode(out)?;
        self.ctx.encode(out)?;
        put_b(out, &self.channel)
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::new();
        self.encode_through_channel(&mut out)?;
        put_u64(&mut out, self.channel_seq);
        put_optional_id(&mut out, self.previous.as_ref())?;
        put_b(&mut out, &self.source_repo)?;
        put_id(&mut out, &self.source_revision)?;
        put_optional_id(&mut out, self.tag_entry.as_ref())?;
        put_id_list(&mut out, &self.evidence)?;
        pqvcs_server_foundation::rec_codec::put_n(&mut out, self.artifacts.len())?;
        for artifact in &self.artifacts {
            put_b(&mut out, &artifact.name)?;
            put_id(&mut out, &artifact.digest)?;
        }
        Ok(out)
    }

    /// Admission: refused while the companion capability is off, then refused
    /// for a signer profile that is not active. An inactive profile is never
    /// admitted.
    pub fn admit(&self, active: &ProfileSet, capability_enabled: bool) -> Result<(), RecordError> {
        if !capability_enabled {
            return Err(RecordError::companion_gated());
        }
        self.header.admit(active)
    }

    /// Checks that this manifest may follow `prior` (with `prior_id`, the ID of
    /// the exact prior payload) on the same channel. `None` means no release
    /// exists yet, so this must be sequence 1.
    ///
    /// A different channel is `ScopeMismatch` at the channel, an unrelated
    /// predecessor is `ScopeMismatch` at `previousManifest`, and a gap, repeat
    /// or rollback is `MonotonicityViolation` at the last byte of `channelSeq`.
    pub fn check_successor(
        &self,
        prior: Option<(&ReleaseManifest, &TypedId)>,
    ) -> Result<(), RecordError> {
        let mut head = Vec::new();
        self.encode_through_channel(&mut head)?;
        let channel_at = head.len().saturating_sub(self.channel.len());
        let seq_last = head.len().saturating_add(7);
        let previous_at = head.len().saturating_add(8).saturating_add(4);
        let monotonic = || RecordError::new(RecordErrorKind::MonotonicityViolation, seq_last);
        let Some((prior, prior_id)) = prior else {
            return if self.channel_seq == 1 {
                Ok(())
            } else {
                Err(monotonic())
            };
        };
        if self.channel != prior.channel {
            return Err(RecordError::new(RecordErrorKind::ScopeMismatch, channel_at));
        }
        if prior.channel_seq.checked_add(1) != Some(self.channel_seq) {
            return Err(monotonic());
        }
        if self.previous.as_ref() != Some(prior_id) {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                previous_at,
            ));
        }
        Ok(())
    }

    /// Both signatures and the policy's independent authorizers are required.
    /// Missing either signature or any approval is `NotEnabled`; a root
    /// signature for another purpose, from another root or over other bytes is
    /// `ScopeMismatch`. State errors carry offset 0.
    pub fn check_authorized(&self, evidence: &ReleaseEvidence) -> Result<(), RecordError> {
        let refuse = |kind| Err(RecordError::new(kind, 0));
        if !evidence.f_endorsement_verified {
            return refuse(RecordErrorKind::NotEnabled);
        }
        let Some(root) = evidence.root_signature else {
            return refuse(RecordErrorKind::NotEnabled);
        };
        if root.purpose != RELEASE_ROOT_PURPOSE
            || !root.signer_is_release_root
            || !root.covers_this_manifest
        {
            return refuse(RecordErrorKind::ScopeMismatch);
        }
        if evidence.independent_approvals < evidence.required_approvals {
            return refuse(RecordErrorKind::NotEnabled);
        }
        Ok(())
    }

    /// Distinct artifact names, as a set.
    pub fn artifact_names(&self) -> BTreeSet<&[u8]> {
        self.artifacts.iter().map(|a| a.name.as_slice()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-13/AT-C11: release-manifest/v1 positive and single-field negatives

    fn artifact(name: &[u8], fill: u8) -> Vec<u8> {
        [e::b(name), e::id384(fill)].concat()
    }
    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            ("ctx", e::ctx(2)),
            ("channel", e::b(b"stable")),
            ("seq", e::u(1)),
            ("previous", e::b(b"")),
            ("repo", e::d(5)),
            ("revision", e::id384(6)),
            ("tag_entry", e::b(b"")),
            ("evidence", e::list(&[e::id384(1), e::id384(2)])),
            (
                "artifacts",
                e::list(&[artifact(b"a.tar", 1), artifact(b"b.tar", 2)]),
            ),
        ])
    }
    fn second() -> Parts {
        parts()
            .with("seq", e::u(2))
            .with("previous", e::b(&e::id384(9)))
            .with("tag_entry", e::b(&e::id384(4)))
    }
    fn fail(kind: RecordErrorKind, offset: usize) -> Result<ReleaseManifest, RecordError> {
        Err(RecordError::new(kind, offset))
    }
    fn dec(p: &Parts) -> Result<ReleaseManifest, RecordError> {
        ReleaseManifest::decode(&p.bytes())
    }

    #[test]
    fn positive_cases_roundtrip() {
        assert_eq!(TAG.len(), 26);
        for p in [parts(), second(), parts().with("sh", e::sh_default())] {
            let m = dec(&p).unwrap();
            assert_eq!(m.encode().unwrap(), p.bytes());
        }
        let m = dec(&second()).unwrap();
        assert!(m.previous.is_some() && m.tag_entry.is_some());
        assert_eq!(m.artifact_names().len(), 2);
    }

    #[test]
    fn single_field_negatives_assert_the_exact_error() {
        let p = parts();
        assert_eq!(
            dec(&p.with("tag", b"pqvcs/release-manifest/v2\0".to_vec())),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        let mut sh = e::sh_strict();
        sh[4] ^= 1;
        assert_eq!(
            dec(&p.with("sh", sh)),
            fail(RecordErrorKind::InvalidValue, 30)
        );
        let bad_ctx = [e::d(1), e::d(2), e::b(&[3; 2]), e::d(4), e::u(2)].concat();
        assert_eq!(
            dec(&p.with("ctx", bad_ctx)),
            fail(RecordErrorKind::Malformed, 122 + 40)
        );
        // channel grammar, at the first content byte
        let at = p.at("channel") + 4;
        for bad in [&b""[..], b"Stable", b"a b", b"a/b", b".."] {
            assert_eq!(
                dec(&p.with("channel", e::b(bad))),
                fail(RecordErrorKind::InvalidValue, at),
                "{bad:?}"
            );
        }
        assert_eq!(
            dec(&p.with("channel", e::b(&[b'a'; 65]))),
            fail(RecordErrorKind::Malformed, at - 4)
        );
        assert!(dec(&p.with("channel", e::b(&[b'a'; 64]))).is_ok());
        // sequence 0
        assert_eq!(
            dec(&p.with("seq", e::u(0))),
            fail(RecordErrorKind::InvalidValue, p.at("seq") + 7)
        );
        // previous: present at sequence 1, absent after it
        let prev_at = p.at("previous") + 4;
        assert_eq!(
            dec(&p.with("previous", e::b(&e::id384(9)))),
            fail(RecordErrorKind::InvalidValue, prev_at)
        );
        assert_eq!(
            dec(&p.with("seq", e::u(2))),
            fail(RecordErrorKind::InvalidValue, prev_at)
        );
        // previous that is not exactly one ID
        let bad_prev = e::b(&[e::b(b"sha1"), e::b(&[0; 20])].concat());
        assert_eq!(
            dec(&second().with("previous", bad_prev)),
            fail(RecordErrorKind::InvalidValue, prev_at + 4)
        );
        let trailing = e::b(&[e::id384(9), vec![0]].concat());
        assert_eq!(
            dec(&second().with("previous", trailing)),
            fail(RecordErrorKind::TrailingBytes, prev_at + e::id384(9).len())
        );
        // repo width, revision algorithm, tag entry
        assert_eq!(
            dec(&p.with("repo", e::b(&[5; 9]))),
            fail(RecordErrorKind::Malformed, p.at("repo"))
        );
        let bad_alg = [e::b(b"sha385"), e::b(&[6; 48])].concat();
        assert_eq!(
            dec(&p.with("revision", bad_alg)),
            fail(RecordErrorKind::InvalidValue, p.at("revision") + 4)
        );
        let bad_tag = e::b(&[e::b(b"sha384"), e::b(&[4; 47])].concat());
        assert_eq!(
            dec(&p.with("tag_entry", bad_tag)),
            fail(RecordErrorKind::Malformed, p.at("tag_entry") + 4 + 10)
        );
        // evidence unsorted
        let item = e::id384(1).len();
        assert_eq!(
            dec(&p.with("evidence", e::list(&[e::id384(2), e::id384(1)]))),
            fail(RecordErrorKind::InvalidValue, p.at("evidence") + 4 + item)
        );
        // artifacts: unsorted, duplicate, bad name, empty name
        let a_at = p.at("artifacts") + 4;
        let first = artifact(b"b.tar", 2).len();
        for list in [
            vec![artifact(b"b.tar", 2), artifact(b"a.tar", 1)],
            vec![artifact(b"a.tar", 1), artifact(b"a.tar", 2)],
        ] {
            assert_eq!(
                dec(&p.with("artifacts", e::list(&list))),
                fail(RecordErrorKind::InvalidValue, a_at + first)
            );
        }
        for bad in [&b""[..], b"a/b", b"a b", b"."] {
            assert_eq!(
                dec(&p.with("artifacts", e::list(&[artifact(bad, 1)]))),
                fail(RecordErrorKind::InvalidValue, a_at + 4),
                "{bad:?}"
            );
        }
        let mut t = p.bytes();
        t.push(0);
        assert_eq!(
            ReleaseManifest::decode(&t),
            fail(RecordErrorKind::TrailingBytes, t.len() - 1)
        );
    }

    #[test]
    fn every_truncation_is_refused_at_or_before_the_cut() {
        for p in [parts(), second()] {
            let ok = p.bytes();
            for cut in 0..ok.len() {
                let err = ReleaseManifest::decode(&ok[..cut]).unwrap_err();
                match err.kind {
                    RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                    RecordErrorKind::Malformed => assert!(err.offset < cut, "cut {cut}"),
                    other => panic!("cut {cut}: {other:?}"),
                }
            }
        }
    }

    #[test]
    fn admission_is_off_until_the_capability_is_enabled_and_never_for_inactive_profiles() {
        let m = dec(&parts()).unwrap();
        let strict = ProfileSet::singleton(Profile::Strict);
        assert_eq!(
            m.admit(&strict, false),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
        assert_eq!(
            m.admit(&ProfileSet::all(), false),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 0))
        );
        assert_eq!(m.admit(&strict, true), Ok(()));
        assert_eq!(
            m.admit(&ProfileSet::singleton(Profile::Default), true),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 30))
        );
    }

    #[test]
    fn channel_must_advance_by_exactly_one_from_a_related_predecessor() {
        let first = dec(&parts()).unwrap();
        let first_id = TypedId {
            alg: pqvcs_server_foundation::rec_codec::HashAlg::Sha384,
            digest: vec![9; 48],
        };
        let next = dec(&second()).unwrap();
        assert_eq!(first.check_successor(None), Ok(()));
        assert_eq!(next.check_successor(Some((&first, &first_id))), Ok(()));
        let seq_last = parts().at("seq") + 7;
        // no release yet, but this is sequence 2
        assert_eq!(
            next.check_successor(None),
            Err(RecordError::new(
                RecordErrorKind::MonotonicityViolation,
                seq_last
            ))
        );
        // the predecessor is already at this sequence (repeat), ahead of it (rollback), or two behind (gap)
        for seq in [2u64, 3, 0] {
            let mut stale = first.clone();
            stale.channel_seq = seq;
            assert_eq!(
                next.check_successor(Some((&stale, &first_id))),
                Err(RecordError::new(
                    RecordErrorKind::MonotonicityViolation,
                    seq_last
                )),
                "{seq}"
            );
        }
        // a predecessor from another channel, and an unrelated predecessor
        let mut other = first.clone();
        other.channel = b"beta".to_vec();
        assert_eq!(
            next.check_successor(Some((&other, &first_id))),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                parts().at("channel") + 4
            ))
        );
        let unrelated = TypedId {
            digest: vec![8; 48],
            ..first_id.clone()
        };
        assert_eq!(
            next.check_successor(Some((&first, &unrelated))),
            Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                parts().at("previous") + 4
            ))
        );
    }

    #[test]
    fn both_signatures_and_the_policy_authorizers_are_required() {
        let m = dec(&parts()).unwrap();
        let good_root = RootSignatureFacts {
            purpose: RELEASE_ROOT_PURPOSE,
            signer_is_release_root: true,
            covers_this_manifest: true,
        };
        let good = ReleaseEvidence {
            f_endorsement_verified: true,
            root_signature: Some(good_root),
            independent_approvals: 2,
            required_approvals: 2,
        };
        assert_eq!(m.check_authorized(&good), Ok(()));
        let not_enabled = Err(RecordError::new(RecordErrorKind::NotEnabled, 0));
        let mismatch = Err(RecordError::new(RecordErrorKind::ScopeMismatch, 0));
        // missing F endorsement; missing release-root signature; too few approvals
        assert_eq!(
            m.check_authorized(&ReleaseEvidence {
                f_endorsement_verified: false,
                ..good
            }),
            not_enabled
        );
        assert_eq!(
            m.check_authorized(&ReleaseEvidence {
                root_signature: None,
                ..good
            }),
            not_enabled
        );
        assert_eq!(
            m.check_authorized(&ReleaseEvidence {
                independent_approvals: 1,
                ..good
            }),
            not_enabled
        );
        // same bytes signed under purpose 1, by the log-issuance root, or over other bytes
        for root in [
            RootSignatureFacts {
                purpose: 1,
                ..good_root
            },
            RootSignatureFacts {
                signer_is_release_root: false,
                ..good_root
            },
            RootSignatureFacts {
                covers_this_manifest: false,
                ..good_root
            },
        ] {
            assert_eq!(
                m.check_authorized(&ReleaseEvidence {
                    root_signature: Some(root),
                    ..good
                }),
                mismatch
            );
        }
    }
}
