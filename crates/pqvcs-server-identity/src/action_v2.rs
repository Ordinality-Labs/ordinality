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
