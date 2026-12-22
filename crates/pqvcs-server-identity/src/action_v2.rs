//! `action/v2` (task 1.55): the domain-bound action record.
//!
//! ```text
//! tag(pqvcs/action/v2) || SH || D(domain) || D(repoLog)
//! || U(actionType) || K(actorKeyID) || B(deviceOrWorkloadID)
//! || B(delegationID) || B(runID) || B(scopeRepoID) || L(B(path))
//! || U(baseIndex) || B(baseEntryID) || L(ID(input)) || L(ID(output))
//! || optional ID(intent) || U(clientTime)
//! ```
//!
//! Wire table section 5 `action/v2`. The v1 fields 1..11 keep their order, but
//! the signed bytes now bind the authority domain and the repository log, so a
//! valid key and payload replayed in a foreign domain or log is refused
//! ([`RecordErrorKind::ScopeMismatch`] at the first content byte of the
//! domain, repo-log or scope repository field). The scope repository must be
//! the repository the verifier pins.
//!
//! `delegationID` and `runID` are both empty or both present. `baseEntryID` is
//! empty only when `baseIndex` is 0 (a nonempty ID at index 0 is a real base), and otherwise is a native-width hash
//! (assumption: Entry_ID width is the log's native hash width). Lists are
//! sorted by encoded bytes and unique. An absent intent is one empty byte
//! string.
//!
//! v1 records stay readable by the kernel: [`classify`] reports them as
//! [`Version::V1Historical`] and [`ActionV2::decode`] refuses a v1 tag with
//! `UnknownRecord`, so a v1 record is never admitted as domain-bound v2
//! authority. The decoder is pure; signatures are verified elsewhere.

use std::cmp::Ordering;

use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{
    check_record_size, put_b, put_id, put_id_list, put_n, put_u64, HashAlg, Reader, RecordError,
    RecordErrorKind, SignedHeader, TypedId,
};

/// Exact v2 tag, including the terminal NUL (16 bytes).
pub const TAG: &[u8] = b"pqvcs/action/v2\0";
/// Exact v1 tag, including the terminal NUL (16 bytes).
pub const V1_TAG: &[u8] = b"pqvcs/action/v1\0";
/// Largest device/workload, run or path field in bytes.
pub const MAX_TEXT_BYTES: usize = 4_096;
/// Highest action type code.
pub const MAX_ACTION_TYPE: u64 = 10;

/// Which action record version a byte string carries.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// A v1 record: historical read only, never new domain-bound authority.
    V1Historical,
    /// A v2 record.
    V2,
    /// Neither tag.
    Unknown,
}

/// Names the version from the tag alone.
pub fn classify(bytes: &[u8]) -> Version {
    if bytes.starts_with(TAG) {
        Version::V2
    } else if bytes.starts_with(V1_TAG) {
        Version::V1Historical
    } else {
        Version::Unknown
    }
}

/// What the verifier pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expect {
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository log the action is for.
    pub repo_log: [u8; 16],
    /// Repository named by the scope.
    pub repo_id: [u8; 16],
    /// Native hash of the log; fixes the `baseEntryID` and `delegationID` width.
    pub native: HashAlg,
}

/// The scope of an action.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scope {
    /// Repository, equal to the pinned one.
    pub repo_id: [u8; 16],
    /// Repo-relative paths, sorted by encoded bytes and unique.
    pub paths: Vec<Vec<u8>>,
}

/// A decoded `action/v2` payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActionV2 {
    /// Signed header.
    pub signed_header: SignedHeader,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Repository log.
    pub repo_log: [u8; 16],
    /// Action type, 1..=10.
    pub action_type: u64,
    /// Actor Key_ID.
    pub actor_key: [u8; 48],
    /// Device or workload ID; may be empty.
    pub device_or_workload: Vec<u8>,
    /// Delegation Entry_ID, empty when absent.
    pub delegation: Vec<u8>,
    /// Run ID, present exactly when `delegation` is.
    pub run: Vec<u8>,
    /// Scope.
    pub scope: Scope,
    /// Base log index.
    pub base_index: u64,
    /// Base Entry_ID, empty exactly when `base_index` is 0.
    pub base_entry: Vec<u8>,
    /// Input object IDs.
    pub inputs: Vec<TypedId>,
    /// Output object IDs.
    pub outputs: Vec<TypedId>,
    /// Intent attachment, when present.
    pub intent: Option<TypedId>,
    /// Informational client time.
    pub client_time: u64,
}

fn compare_encoded(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

impl ActionV2 {
    /// Decodes exactly one payload against the verifier's pins.
    pub fn decode(input: &[u8], expect: &Expect) -> Result<Self, RecordError> {
        check_record_size(input)?;
        let mut r = Reader::new(input);
        r.tag(TAG)?;
        let signed_header = r.signed_header()?;
        let domain = r.b_exact(16)?;
        if domain.bytes != expect.domain {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                domain.start,
            ));
        }
        let repo_log = r.b_exact(16)?;
        if repo_log.bytes != expect.repo_log {
            return Err(RecordError::new(
                RecordErrorKind::ScopeMismatch,
                repo_log.start,
            ));
        }
        let action_type = r.u64_range(1, MAX_ACTION_TYPE)?;
        let actor_key = r.k()?;
        let device_or_workload = r.b_max(MAX_TEXT_BYTES)?.bytes.to_vec();
        let delegation = r.b()?;
        if !hash_width_or_empty(delegation.bytes.len(), expect.native) {
            return Err(RecordError::new(
                RecordErrorKind::Malformed,
                delegation.prefix(),
            ));
        }
        let run = r.b_max(MAX_TEXT_BYTES)?;
        if delegation.bytes.is_empty() != run.bytes.is_empty() {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, run.start));
        }
        let scope = read_scope(&mut r, expect)?;
        let base_index = r.u64()?;
        let base_entry = r.b()?;
        if !hash_width_or_empty(base_entry.bytes.len(), expect.native) {
            return Err(RecordError::new(
                RecordErrorKind::Malformed,
                base_entry.prefix(),
            ));
        }
        if base_entry.bytes.is_empty() && base_index != 0 {
            return Err(RecordError::new(
                RecordErrorKind::InvalidValue,
                base_entry.start,
            ));
        }
        let inputs = r.id_list(false)?;
        let outputs = r.id_list(false)?;
        let intent = read_intent(&mut r)?;
        let client_time = r.u64()?;
        r.finish()?;
        Ok(Self {
            signed_header,
            domain: expect.domain,
            repo_log: expect.repo_log,
            action_type,
            actor_key,
            device_or_workload,
            delegation: delegation.bytes.to_vec(),
            run: run.bytes.to_vec(),
            scope,
            base_index,
            base_entry: base_entry.bytes.to_vec(),
            inputs,
            outputs,
            intent,
            client_time,
        })
    }

    /// Canonical bytes; `encode(decode(b)) == b` for every accepted input.
    pub fn encode(&self) -> Result<Vec<u8>, RecordError> {
        let mut out = Vec::from(TAG);
        self.signed_header.encode(&mut out)?;
        put_b(&mut out, &self.domain)?;
        put_b(&mut out, &self.repo_log)?;
        put_u64(&mut out, self.action_type);
        put_b(&mut out, &self.actor_key)?;
        put_b(&mut out, &self.device_or_workload)?;
        put_b(&mut out, &self.delegation)?;
        put_b(&mut out, &self.run)?;
        put_b(&mut out, &self.scope.repo_id)?;
        put_n(&mut out, self.scope.paths.len())?;
        for path in &self.scope.paths {
            put_b(&mut out, path)?;
        }
        put_u64(&mut out, self.base_index);
        put_b(&mut out, &self.base_entry)?;
        put_id_list(&mut out, &self.inputs)?;
        put_id_list(&mut out, &self.outputs)?;
        match &self.intent {
            Some(id) => put_id(&mut out, id)?,
            None => put_b(&mut out, &[])?,
        }
        put_u64(&mut out, self.client_time);
        Ok(out)
    }

    /// Admission: the signed header's profile must be active.
    pub fn admit(&self, active: &ProfileSet) -> Result<(), RecordError> {
        self.signed_header.admit(active)
    }
}

fn hash_width_or_empty(len: usize, native: HashAlg) -> bool {
    len == 0 || len == native.width()
}

fn read_scope(r: &mut Reader<'_>, expect: &Expect) -> Result<Scope, RecordError> {
    let repo = r.b_exact(16)?;
    if repo.bytes != expect.repo_id {
        return Err(RecordError::new(RecordErrorKind::ScopeMismatch, repo.start));
    }
    let count = r.count(4)?;
    let mut paths: Vec<Vec<u8>> = Vec::new();
    for _ in 0..count {
        let at = r.pos();
        let path = r.b_max(MAX_TEXT_BYTES)?;
        if paths
            .last()
            .is_some_and(|prev| compare_encoded(prev, path.bytes) != Ordering::Less)
        {
            return Err(RecordError::new(RecordErrorKind::InvalidValue, at));
        }
        paths.push(path.bytes.to_vec());
    }
    Ok(Scope {
        repo_id: expect.repo_id,
        paths,
    })
}

fn read_intent(r: &mut Reader<'_>) -> Result<Option<TypedId>, RecordError> {
    let first = r.b()?;
    if first.bytes.is_empty() {
        return Ok(None);
    }
    let alg = [HashAlg::Sha384, HashAlg::Sha512]
        .into_iter()
        .find(|alg| alg.name() == first.bytes)
        .ok_or_else(|| RecordError::new(RecordErrorKind::InvalidValue, first.start))?;
    let digest = r.b_exact(alg.width())?;
    Ok(Some(TypedId {
        alg,
        digest: digest.bytes.to_vec(),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_wire_test_support::rec_codec::{self as e, Parts};

    // Feature: m4-server-core, Property AT-04/AT-05: action/v2 binds domain, log and scope

    fn expect() -> Expect {
        Expect {
            domain: [1; 16],
            repo_log: [2; 16],
            repo_id: [3; 16],
            native: HashAlg::Sha384,
        }
    }

    fn parts() -> Parts {
        Parts(vec![
            ("tag", TAG.to_vec()),
            ("sh", e::sh_strict()),
            ("domain", e::d(1)),
            ("repoLog", e::d(2)),
            ("type", e::u(1)),
            ("actor", e::k(9)),
            ("device", e::b(b"dev")),
            ("delegation", e::b(&[7; 48])),
            ("run", e::b(b"run")),
            ("repo", e::d(3)),
            ("paths", e::list(&[e::b(b"a"), e::b(b"b")])),
            ("baseIndex", e::u(5)),
            ("base", e::b(&[6; 48])),
            ("inputs", e::list(&[e::id384(1)])),
            ("outputs", e::list(&[e::id384(2), e::id384(3)])),
            ("intent", e::id384(4)),
            ("time", e::u(99)),
        ])
    }

    fn dec(p: &Parts) -> Result<ActionV2, RecordError> {
        ActionV2::decode(&p.bytes(), &expect())
    }

    fn fail(kind: RecordErrorKind, offset: usize) -> Result<ActionV2, RecordError> {
        Err(RecordError::new(kind, offset))
    }

    #[test]
    fn positive_roundtrips_and_sh_sits_at_offset_16() {
        let p = parts();
        assert_eq!(TAG.len(), 16);
        assert_eq!(p.at("sh"), 16);
        let action = dec(&p).unwrap();
        assert_eq!(action.encode().unwrap(), p.bytes());
        assert_eq!(action.signed_header.profile_offset, 20);
        assert_eq!(
            action.admit(&ProfileSet::singleton(Profile::Strict)),
            Ok(())
        );
        // no delegation, no base, no intent
        let bare = p
            .with("delegation", e::b(b""))
            .with("run", e::b(b""))
            .with("baseIndex", e::u(0))
            .with("base", e::b(b""))
            .with("intent", e::b(b""));
        let bare_action = dec(&bare).unwrap();
        assert_eq!(bare_action.intent, None);
        assert_eq!(bare_action.encode().unwrap(), bare.bytes());
    }

    #[test]
    fn foreign_domain_log_or_repo_with_same_key_is_scope_mismatch() {
        let p = parts();
        assert_eq!(
            dec(&p.with("domain", e::d(8))),
            fail(RecordErrorKind::ScopeMismatch, p.at("domain") + 4)
        );
        assert_eq!(
            dec(&p.with("repoLog", e::d(8))),
            fail(RecordErrorKind::ScopeMismatch, p.at("repoLog") + 4)
        );
        assert_eq!(
            dec(&p.with("repo", e::d(8))),
            fail(RecordErrorKind::ScopeMismatch, p.at("repo") + 4)
        );
        // the same bytes decode under the matching pins only
        let foreign = Expect {
            domain: [8; 16],
            ..expect()
        };
        assert_eq!(
            ActionV2::decode(&p.bytes(), &foreign),
            fail(RecordErrorKind::ScopeMismatch, p.at("domain") + 4)
        );
    }

    #[test]
    fn v1_tag_is_unknown_for_v2_but_classified_historical() {
        let v1 = p_with_tag(V1_TAG);
        assert_eq!(classify(&v1), Version::V1Historical);
        assert_eq!(
            ActionV2::decode(&v1, &expect()),
            fail(RecordErrorKind::UnknownRecord, 0)
        );
        assert_eq!(classify(&parts().bytes()), Version::V2);
        assert_eq!(classify(b"pqvcs/other/v1\0"), Version::Unknown);
    }

    fn p_with_tag(tag: &[u8]) -> Vec<u8> {
        parts().with("tag", tag.to_vec()).bytes()
    }

    #[test]
    fn single_field_negatives_assert_exact_errors() {
        let p = parts();
        assert_eq!(
            dec(&p.with("type", e::u(0))),
            fail(RecordErrorKind::InvalidValue, p.at("type") + 7)
        );
        assert_eq!(
            dec(&p.with("type", e::u(11))),
            fail(RecordErrorKind::InvalidValue, p.at("type") + 7)
        );
        assert_eq!(
            dec(&p.with("actor", e::b(&[9; 47]))),
            fail(RecordErrorKind::Malformed, p.at("actor"))
        );
        // delegation without run, and run without delegation
        assert_eq!(
            dec(&p.with("run", e::b(b""))),
            fail(RecordErrorKind::InvalidValue, p.at("run") + 4)
        );
        assert_eq!(
            dec(&p.with("delegation", e::b(b""))),
            fail(RecordErrorKind::InvalidValue, p.at("run") - 48 + 4)
        );
        // base: empty with a nonzero index, and present with index 0 is a real base
        assert_eq!(
            dec(&p.with("base", e::b(b""))),
            fail(RecordErrorKind::InvalidValue, p.at("base") + 4)
        );
        assert!(dec(&p.with("baseIndex", e::u(0))).is_ok_and(|a| a.base_entry.len() == 48));
        assert_eq!(
            dec(&p.with("baseIndex", e::u(0)).with("base", e::b(b""))).map(|a| a.base_index),
            Ok(0)
        );
        // base of a foreign width
        assert_eq!(
            dec(&p.with("base", e::b(&[6; 64]))),
            fail(RecordErrorKind::Malformed, p.at("base"))
        );
        // paths unsorted or duplicate: error at the second item's prefix
        let second = p.at("paths") + 4 + 5;
        for paths in [
            e::list(&[e::b(b"b"), e::b(b"a")]),
            e::list(&[e::b(b"a"), e::b(b"a")]),
        ] {
            assert_eq!(
                dec(&p.with("paths", paths)),
                fail(RecordErrorKind::InvalidValue, second)
            );
        }
        // an unknown intent algorithm
        assert_eq!(
            dec(&p.with("intent", [e::b(b"md5"), e::b(&[4; 48])].concat())),
            fail(RecordErrorKind::InvalidValue, p.at("intent") + 4)
        );
        // trailing byte
        let mut t = p.bytes();
        t.push(0);
        assert_eq!(
            ActionV2::decode(&t, &expect()),
            fail(RecordErrorKind::TrailingBytes, t.len() - 1)
        );
    }

    #[test]
    fn every_truncation_is_refused() {
        let ok = parts().bytes();
        for cut in 0..ok.len() {
            let err = ActionV2::decode(&ok[..cut], &expect()).unwrap_err();
            match err.kind {
                RecordErrorKind::Truncated => assert_eq!(err.offset, cut, "cut {cut}"),
                RecordErrorKind::Malformed | RecordErrorKind::UnknownRecord => {
                    assert!(err.offset <= cut, "cut {cut}");
                }
                other => panic!("cut {cut}: {other:?}"),
            }
        }
    }

    #[test]
    fn inactive_profile_is_not_admitted() {
        let action = dec(&parts()).unwrap();
        assert_eq!(
            action.admit(&ProfileSet::singleton(Profile::Default)),
            Err(RecordError::new(RecordErrorKind::NotEnabled, 20))
        );
    }
}
