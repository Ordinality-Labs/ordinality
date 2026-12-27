//! Sections 5/6 suffix-and-preimage history verifier (task 2.22).
//!
//! Section 5 is the exact authority-journal suffix `L(U(seq)||B(header))` and
//! section 6 is the preimage dictionary defined in [`crate::proof_preimage`].
//! This module performs the bounded deterministic replay that joins them:
//! journal rows are contiguous, hash-chained and capped; every projected entry
//! is matched at its journal occurrence to exactly one form-1 preimage and one
//! form-5 PB closure; journal-only authorization sidecars, non-target seals
//! and stop dispositions are matched to forms 2, 4 and 3. It then derives the
//! exact dependency census and invokes the section-6 census verifier, so an
//! unreferenced input is refused as unused and a withheld row or preimage is
//! `Incomplete`, never success.
//!
//! Cryptography stays outside the core. The caller supplies the native hash
//! implementation and a [`HistoryAuthorization`] implementation that decides,
//! for the exact replayed position, both package signature validity and
//! whether the signing key was authorized then. This verifier binds the exact
//! signer key, role, event type, journal position, prior header and old policy
//! bytes into that decision context. Policy bytes are replayed in journal
//! order: a PB must name the digest of the exact old policy payload, the
//! closure must carry that payload, and a projected `policy/v1` successor must
//! satisfy [`Policy::check_successor`].
//!
//! Warm replay begins at a caller-authenticated cut. The caller supplies the
//! domain and journal, immutable genesis policy and region, existing repository
//! bindings, first sequence, prior header digest, identity position, native
//! hash and exact live policy payloads at that cut. Cold replay must start at
//! genesis sequence zero and derives the initial policy and journal state from
//! genesis. Identity append proofs, complete event quorum/evidence decisions,
//! root activation reduction, non-target receipt prefix facts and stop
//! disposition checks are caller-provided through [`HistoryAuthorization`];
//! absent decisions fail closed. Merkle inclusion/consistency proofs are owned
//! by the native-head replay tasks; this verifier enforces the exact positions
//! and payload references visible in sections 5/6 rather than treating foreign
//! tree state as local truth.

use std::collections::BTreeMap;
use std::fmt;

use crate::projected_carrier::{self, CarrierRow, PrimarySlot};
use crate::proof_preimage::{
    encoded_typed_id, verify_dictionary, ClosurePayload, DependencyCensus, NativeHasher,
    PreimageErrorKind, PreimageForm, PreimageItem, ProofPreimageDictionary,
};
use pqvcs_server_foundation::config::ProfileSet;
use pqvcs_server_foundation::rec_codec::{put_b, put_n, put_u64, HashAlg, Reader, TypedId};
use pqvcs_server_identity::authority_event::{
    AuthorityEvent, Body, EventType, PolicyBody, ProjectionBody,
};
use pqvcs_server_identity::endorsement::{Package, Role};
use pqvcs_server_ops_core::envelope_v2::{self, EnvelopeV2, NativeHash};
use pqvcs_wire::capsule::Capsule;
use pqvcs_wire::policy::Policy;

/// Largest number of authority-journal rows replayed from section 5.
pub const MAX_SUFFIX_EVENTS: usize = 65_536;

/// Why section 5/6 history verification failed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum HistoryErrorKind {
    /// Input ended inside a field.
    Truncated,
    /// Bytes remained after a field.
    TrailingBytes,
    /// A length, width, hash commitment or canonical encoding was malformed.
    Malformed,
    /// A value violated the section 5/6 grammar or journal chain.
    InvalidValue,
    /// A preimage, envelope, key or policy was bound to a different scope.
    ScopeMismatch,
    /// Sequence, index or epoch ordering was violated.
    MonotonicityViolation,
    /// A required journal row, preimage, closure or warm-start state was absent.
    Incomplete,
    /// A required hash or authorization implementation was unavailable or refused.
    NotEnabled,
    /// The supplied suffix exceeded the deterministic replay budget.
    ProofBudgetExceeded,
}

impl HistoryErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Truncated => "ERR_HISTORY_TRUNCATED",
            Self::TrailingBytes => "ERR_HISTORY_TRAILING_BYTES",
            Self::Malformed => "ERR_HISTORY_MALFORMED",
            Self::InvalidValue => "ERR_HISTORY_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_HISTORY_SCOPE_MISMATCH",
            Self::MonotonicityViolation => "ERR_HISTORY_MONOTONICITY",
            Self::Incomplete => "ERR_HISTORY_INCOMPLETE",
            Self::NotEnabled => "ERR_HISTORY_NOT_ENABLED",
            Self::ProofBudgetExceeded => "ERR_HISTORY_PROOF_BUDGET_EXCEEDED",
        }
    }
}

/// A history refusal. `seq` is the journal occurrence when one is known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryError {
    /// Refusal kind.
    pub kind: HistoryErrorKind,
    /// Stable field or relation name.
    pub field: &'static str,
    /// Byte offset in the field's local encoding, or zero for a state comparison.
    pub offset: usize,
    /// Journal sequence when known.
    pub seq: Option<u64>,
}

impl HistoryError {
    fn new(kind: HistoryErrorKind, field: &'static str, offset: usize, seq: Option<u64>) -> Self {
        Self {
            kind,
            field,
            offset,
            seq,
        }
    }
}

impl fmt::Display for HistoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.seq {
            Some(seq) => write!(
                f,
                "{} in {} at byte {} (seq {})",
                self.kind.code(),
                self.field,
                self.offset,
                seq
            ),
            None => write!(
                f,
                "{} in {} at byte {}",
                self.kind.code(),
                self.field,
                self.offset
            ),
        }
    }
}

impl std::error::Error for HistoryError {}

fn err(kind: HistoryErrorKind, field: &'static str, seq: Option<u64>) -> HistoryError {
    HistoryError::new(kind, field, 0, seq)
}

/// Exact policy bytes at a warm-start cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySnapshot {
    /// Repository scope; `None` is the domain/template scope carried by genesis.
    pub repo: Option<[u8; 16]>,
    /// Exact canonical `policy/v1` payload.
    pub payload: Vec<u8>,
}

/// A caller-authenticated warm-start cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WarmStart {
    /// Authenticated authority domain at the cut.
    pub domain: [u8; 16],
    /// Authenticated authority journal at the cut, including seal-only starts.
    pub journal: [u8; 16],
    /// Immutable genesis policy template payload.
    pub genesis_policy_payload: Vec<u8>,
    /// Immutable genesis region.
    pub genesis_region: Vec<u8>,
    /// Already bound repository IDs and their unique target logs.
    pub bindings: BTreeMap<[u8; 16], [u8; 16]>,
    /// First sequence number present in section 5. It must be nonzero.
    pub first_seq: u64,
    /// Native hash used by the log at the cut.
    pub native_hash: HashAlg,
    /// Exact digest of the preceding journal header.
    pub prior_header_digest: Vec<u8>,
    /// Identity-tree size at the cut.
    pub identity_size: u64,
    /// Identity-tree root at the cut.
    pub identity_root: Vec<u8>,
    /// Exact policy states at the cut, unique by scope.
    pub policies: Vec<PolicySnapshot>,
}

/// Where suffix replay starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplayStart {
    /// Require row zero and derive the initial state from genesis.
    Cold,
    /// Continue from a locally authenticated complete state at this cut.
    Warm(WarmStart),
}

/// Exact context in which one detached authorization package must be judged.
#[derive(Debug, Clone, Copy)]
pub struct AuthorizationContext<'a> {
    /// Authority domain.
    pub domain: &'a [u8; 16],
    /// Authority journal.
    pub journal: &'a [u8; 16],
    /// Journal sequence of the occurrence.
    pub seq: u64,
    /// Authority event type.
    pub event_type: EventType,
    /// Repository for a projected repository entry, or `None`.
    pub repo: Option<&'a [u8; 16]>,
    /// Exact subject payload bytes being authorized.
    pub subject_payload: &'a [u8],
    /// Exact subject tag including its terminal NUL.
    pub subject_tag: &'a [u8],
    /// Digest of the prior journal header.
    pub prior_header_digest: &'a [u8],
    /// Exact old policy payload bytes in force before this event.
    pub old_policy_payload: &'a [u8],
    /// Digest of those exact bytes.
    pub old_policy_digest: &'a [u8],
    /// Old policy epoch.
    pub policy_epoch: u64,
}

/// Authenticated land and journal prefix used by a seal, including at a warm cut.
#[derive(Debug, Clone)]
pub struct ReceiptPrefix {
    /// Exact adjacent land event.
    pub land_event: AuthorityEvent,
    /// Exact envelope committed by that event.
    pub land_envelope: Vec<u8>,
    /// Verified native journal prefix root through that land.
    pub prefix_root: Vec<u8>,
}

/// Caller-injected exact-position key and signature oracle.
///
/// `Some(true)` means the package signature cryptographically verifies and the
/// signer key was authorized for its role at exactly this journal pre-state.
/// `Some(false)` is a definitive refusal. `None` means the caller cannot
/// evaluate the key class, algorithm or state; it is `NotEnabled`, never a
/// permissive result.
pub trait HistoryAuthorization {
    /// Verifies one package in the exact replayed context.
    fn verify_package(&self, context: &AuthorizationContext<'_>, package: &Package)
        -> Option<bool>;

    /// Verifies the complete authorization set, including when empty.
    /// Implementations must enforce event-specific roles, distinct eligible
    /// approvers and the old-policy threshold at this exact pre-state, using
    /// the complete occurrence evidence rather than counting valid packages.
    /// Carrier-specific evidence roles (operations, signed candidates, hold
    /// subjects, artifact statements and conditional votes) must bind to the
    /// decoded subject and decision, not merely to a supplied evidence list.
    fn verify_event(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        _packages: &[Package],
        _evidence: &[PreimageItem],
    ) -> Option<bool> {
        None
    }

    /// Runs the root-activation reducer with authenticated prior root state,
    /// exact inline root packages, witness and old-policy approvals. Both root
    /// signatures, predecessor/epoch and root-ledger rules must verify.
    fn verify_root_activation(
        &self,
        _context: &AuthorizationContext<'_>,
        _event: &AuthorityEvent,
        _packages: &[Package],
    ) -> Option<bool> {
        None
    }

    /// Supplies an authenticated adjacent land and its prefix root. Missing
    /// prefix facts, including a land before a warm cut, fail closed.
    fn receipt_prefix(
        &self,
        _domain: &[u8; 16],
        _journal: &[u8; 16],
        _land_seq: u64,
    ) -> Option<ReceiptPrefix> {
        None
    }

    /// Validates a complete stop disposition against the authenticated replay
    /// state, including request target, generation, causal row and signatures.
    fn verify_stop_disposition(
        &self,
        _event: &AuthorityEvent,
        _payload: &(Vec<u8>, Vec<u8>),
        _evidence: &[PreimageItem],
        _domain: &[u8; 16],
        _journal: &[u8; 16],
    ) -> Option<bool> {
        None
    }

    /// Authenticates the identity-tree state after appending this exact
    /// envelope. Identity commits fail closed when the caller cannot verify
    /// the append proof at the current pre-state.
    fn advance_identity(
        &self,
        _journal: &[u8; 16],
        _seq: u64,
        _pre_size: u64,
        _pre_root: &[u8],
        _envelope: &[u8],
    ) -> Option<(u64, Vec<u8>)> {
        None
    }
}

/// Inputs to [`verify_history`].
#[derive(Clone, Copy)]
pub struct HistoryInput<'a> {
    /// Active profiles.
    pub profiles: &'a ProfileSet,
    /// Native hash implementation.
    pub hasher: &'a dyn NativeHasher,
    /// Exact-position key/signature oracle.
    pub authorization: &'a dyn HistoryAuthorization,
    /// Cold or warm replay start.
    pub start: &'a ReplayStart,
    /// Lowest journal sequence the proof is required to cover.
    pub required_cover_seq: u64,
}

impl fmt::Debug for HistoryInput<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HistoryInput")
            .field("profiles", &self.profiles)
            .field("hasher", &"<native hasher>")
            .field("authorization", &"<authorization oracle>")
            .field("start", &self.start)
            .field("required_cover_seq", &self.required_cover_seq)
            .finish()
    }
}

/// Successful verification output.
#[derive(Debug)]
pub struct VerifiedHistory {
    /// First replayed journal sequence.
    pub first_seq: u64,
    /// Last replayed journal sequence.
    pub last_seq: u64,
    /// Number of replayed rows.
    pub event_count: usize,
    /// Exact section-6 preimage dictionary.
    pub dictionary: ProofPreimageDictionary,
    /// Exact occurrence census derived from the replay.
    pub census: DependencyCensus,
    /// Final exact policy payloads by scope.
    pub final_policies: BTreeMap<Option<[u8; 16]>, Vec<u8>>,
    /// The caller-authenticated warm start consumed by this replay, or `None`
    /// for a cold replay.
    pub warm_start: Option<WarmStart>,
    /// Complete authenticated replay state at the end of the verified suffix.
    /// A later warm proof may use this value as its start only after the
    /// proof-checkpoint layer binds it to the exact native and publication
    /// roots covering this suffix.
    pub end_start: WarmStart,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct SuffixRow {
    #[doc(hidden)]
    pub seq: u64,
    #[doc(hidden)]
    pub header: Vec<u8>,
    #[doc(hidden)]
    pub event: AuthorityEvent,
}

#[derive(Debug, Clone)]
#[doc(hidden)]
pub struct PolicyState {
    #[doc(hidden)]
    pub payload: Vec<u8>,
    #[doc(hidden)]
    pub digest: Vec<u8>,
    #[doc(hidden)]
    pub decoded: Policy,
}

#[derive(Debug)]
#[doc(hidden)]
pub struct ReplayState {
    native: HashAlg,
    domain: [u8; 16],
    #[doc(hidden)]
    pub journal: [u8; 16],
    #[doc(hidden)]
    pub genesis_policy: PolicyState,
    genesis_region: Vec<u8>,
    #[doc(hidden)]
    pub bindings: BTreeMap<[u8; 16], [u8; 16]>,
    #[doc(hidden)]
    pub identity_size: u64,
    #[doc(hidden)]
    pub identity_root: Vec<u8>,
    #[doc(hidden)]
    pub policies: BTreeMap<Option<[u8; 16]>, PolicyState>,
}

fn hash(
    hasher: &dyn NativeHasher,
    alg: HashAlg,
    bytes: &[u8],
    field: &'static str,
    seq: Option<u64>,
) -> Result<Vec<u8>, HistoryError> {
    hasher
        .hash(alg, bytes)
        .ok_or_else(|| err(HistoryErrorKind::NotEnabled, field, seq))
}

fn counted(parts: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_n(&mut out, parts.len());
    for part in parts {
        out.extend_from_slice(part);
    }
    out
}

fn encode_typed_id(id: &TypedId) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = put_b(&mut out, id.alg.name());
    let _ = put_b(&mut out, &id.digest);
    out
}

#[doc(hidden)]
pub fn encode_id_list(ids: &[TypedId]) -> Vec<u8> {
    counted(&ids.iter().map(encode_typed_id).collect::<Vec<_>>())
}

fn encode_package(package: &Package) -> Vec<u8> {
    let mut out = Vec::new();
    put_u64(&mut out, package.role.code());
    let _ = put_b(&mut out, package.signer.as_bytes());
    let _ = put_b(&mut out, &package.sig_alg);
    let _ = put_b(&mut out, &package.sig);
    out
}

#[doc(hidden)]
pub fn encode_package_list(packages: &[Package]) -> Vec<u8> {
    counted(&packages.iter().map(encode_package).collect::<Vec<_>>())
}

#[doc(hidden)]
pub fn evidence_preimage(evidence: &[TypedId], packages: &[Package]) -> Vec<u8> {
    let mut out = encode_id_list(evidence);
    out.extend_from_slice(&encode_package_list(packages));
    out
}

fn record_kind(kind: pqvcs_server_foundation::rec_codec::RecordErrorKind) -> HistoryErrorKind {
    use pqvcs_server_foundation::rec_codec::RecordErrorKind as K;
    match kind {
        K::Truncated => HistoryErrorKind::Truncated,
        K::TrailingBytes => HistoryErrorKind::TrailingBytes,
        K::Malformed => HistoryErrorKind::Malformed,
        K::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
        K::MonotonicityViolation => HistoryErrorKind::MonotonicityViolation,
        K::NotEnabled => HistoryErrorKind::NotEnabled,
        K::Incomplete => HistoryErrorKind::Incomplete,
        _ => HistoryErrorKind::InvalidValue,
    }
}

fn wire_kind(kind: pqvcs_server_foundation::wire::WireErrorKind) -> HistoryErrorKind {
    use pqvcs_server_foundation::wire::WireErrorKind as K;
    match kind {
        K::Truncated => HistoryErrorKind::Truncated,
        K::TrailingBytes => HistoryErrorKind::TrailingBytes,
        K::Malformed => HistoryErrorKind::Malformed,
        K::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
        K::MonotonicityViolation => HistoryErrorKind::MonotonicityViolation,
        K::NotEnabled => HistoryErrorKind::NotEnabled,
        _ => HistoryErrorKind::InvalidValue,
    }
}

fn preimage_kind(kind: PreimageErrorKind) -> HistoryErrorKind {
    match kind {
        PreimageErrorKind::Truncated => HistoryErrorKind::Truncated,
        PreimageErrorKind::TrailingBytes => HistoryErrorKind::TrailingBytes,
        PreimageErrorKind::Malformed => HistoryErrorKind::Malformed,
        PreimageErrorKind::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
        PreimageErrorKind::NotEnabled => HistoryErrorKind::NotEnabled,
        PreimageErrorKind::Incomplete | PreimageErrorKind::RegistryIncomplete => {
            HistoryErrorKind::Incomplete
        }
        _ => HistoryErrorKind::InvalidValue,
    }
}

fn decode_suffix_row(item: &[u8], profiles: &ProfileSet) -> Result<SuffixRow, HistoryError> {
    let mut reader = Reader::new(item);
    let seq = reader
        .u64()
        .map_err(|e| HistoryError::new(record_kind(e.kind), "section5.seq", e.offset, None))?;
    let header = reader.b().map_err(|e| {
        HistoryError::new(record_kind(e.kind), "section5.header", e.offset, Some(seq))
    })?;
    reader.finish().map_err(|e| {
        HistoryError::new(
            HistoryErrorKind::TrailingBytes,
            "section5.row",
            e.offset,
            Some(seq),
        )
    })?;
    let event = pqvcs_server_identity::authority_event::decode(header.bytes, profiles)
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
    if event.seq != seq {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "section5.seq",
            Some(seq),
        ));
    }
    Ok(SuffixRow {
        seq,
        header: header.bytes.to_vec(),
        event,
    })
}

fn decode_rows(
    capsule: &Capsule<'_>,
    profiles: &ProfileSet,
) -> Result<Vec<SuffixRow>, HistoryError> {
    let section = capsule
        .section(5)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section5", None))?;
    let mut rows = Vec::with_capacity(section.items.len());
    let mut previous: Option<u64> = None;
    for item in &section.items {
        let row = decode_suffix_row(item, profiles)?;
        if previous.is_some_and(|prior| prior >= row.seq) {
            return Err(err(
                HistoryErrorKind::MonotonicityViolation,
                "section5.seq",
                Some(row.seq),
            ));
        }
        previous = Some(row.seq);
        rows.push(row);
    }
    if rows.len() > MAX_SUFFIX_EVENTS {
        return Err(err(
            HistoryErrorKind::ProofBudgetExceeded,
            "section5.rows",
            rows.last().map(|row| row.seq),
        ));
    }
    if rows.is_empty() {
        return Err(err(HistoryErrorKind::Incomplete, "section5.rows", None));
    }
    Ok(rows)
}

fn decode_dictionary(capsule: &Capsule<'_>) -> Result<ProofPreimageDictionary, HistoryError> {
    let section6 = capsule
        .section(6)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section6", None))?;
    let section12 = capsule
        .section(12)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section12", None))?;
    let mut preimages = Vec::with_capacity(section6.items.len());
    let mut prior = None;
    for raw in &section6.items {
        let item = PreimageItem::decode(raw).map_err(|e| {
            HistoryError::new(preimage_kind(e.kind), "section6.item", e.offset, None)
        })?;
        let key = (
            item.seq,
            item.form.code(),
            encoded_typed_id(&item.subject).map_err(|e| {
                HistoryError::new(
                    preimage_kind(e.kind),
                    "section6.subject",
                    e.offset,
                    Some(item.seq),
                )
            })?,
        );
        if prior.as_ref().is_some_and(|old| *old >= key) {
            return Err(err(
                HistoryErrorKind::MonotonicityViolation,
                "section6.occurrence",
                Some(item.seq),
            ));
        }
        prior = Some(key);
        preimages.push(item);
    }
    let mut objects = Vec::with_capacity(section12.items.len());
    let mut prior_object: Option<Vec<u8>> = None;
    for raw in &section12.items {
        let item = pqvcs_server_ops_core::redacted::CapsuleItem::decode(raw).map_err(|e| {
            HistoryError::new(record_kind(e.kind), "section12.item", e.offset, None)
        })?;
        let encoded = encoded_typed_id(&item.original).map_err(|e| {
            HistoryError::new(preimage_kind(e.kind), "section12.object", e.offset, None)
        })?;
        if prior_object.as_ref().is_some_and(|old| *old >= encoded) {
            return Err(err(
                HistoryErrorKind::MonotonicityViolation,
                "section12.object",
                None,
            ));
        }
        prior_object = Some(encoded);
        objects.push(item);
    }
    Ok(ProofPreimageDictionary { preimages, objects })
}

#[doc(hidden)]
pub fn items_at(
    dictionary: &ProofPreimageDictionary,
    seq: u64,
    form: PreimageForm,
) -> &[PreimageItem] {
    let key = (seq, form.code());
    let start = dictionary
        .preimages
        .partition_point(|item| (item.seq, item.form.code()) < key);
    let tail = dictionary.preimages.get(start..).unwrap_or_default();
    let count = tail.partition_point(|item| (item.seq, item.form.code()) == key);
    let end = start
        .checked_add(count)
        .unwrap_or(dictionary.preimages.len());
    dictionary.preimages.get(start..end).unwrap_or_default()
}

#[doc(hidden)]
pub fn exactly_one<'a>(
    dictionary: &'a ProofPreimageDictionary,
    seq: u64,
    form: PreimageForm,
    field: &'static str,
) -> Result<&'a PreimageItem, HistoryError> {
    let matches = items_at(dictionary, seq, form);
    if matches.is_empty() {
        return Err(err(HistoryErrorKind::Incomplete, field, Some(seq)));
    }
    if matches.len() != 1 {
        return Err(err(HistoryErrorKind::InvalidValue, field, Some(seq)));
    }
    matches
        .first()
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, field, Some(seq)))
}

fn subject_tag(payload: &[u8]) -> &[u8] {
    let end = payload
        .iter()
        .position(|byte| *byte == 0)
        .map_or(payload.len(), |at| at.saturating_add(1));
    payload.get(..end).unwrap_or(&[])
}

fn envelope_hash_kind(native: HashAlg) -> NativeHash {
    match native {
        HashAlg::Sha384 => NativeHash::Sha384,
        HashAlg::Sha512 => NativeHash::Sha512,
    }
}

fn decode_policy(
    payload: &[u8],
    profiles: &ProfileSet,
    seq: Option<u64>,
) -> Result<Policy, HistoryError> {
    let policy = Policy::decode(payload)
        .map_err(|e| HistoryError::new(record_kind(e.kind), "policy/v1", e.offset, seq))?;
    policy.admit(profiles).map_err(|e| {
        HistoryError::new(
            HistoryErrorKind::NotEnabled,
            "policy/v1.profiles",
            e.offset,
            seq,
        )
    })?;
    Ok(policy)
}

#[doc(hidden)]
pub fn policy_state(
    payload: Vec<u8>,
    profiles: &ProfileSet,
    hasher: &dyn NativeHasher,
    native: HashAlg,
    seq: Option<u64>,
) -> Result<PolicyState, HistoryError> {
    let decoded = decode_policy(&payload, profiles, seq)?;
    let digest = hash(hasher, native, &payload, "policy/v1", seq)?;
    Ok(PolicyState {
        payload,
        digest,
        decoded,
    })
}

fn current_policy(
    state: &ReplayState,
    repo: [u8; 16],
    seq: u64,
) -> Result<&PolicyState, HistoryError> {
    let scope = if repo == [0; 16] { None } else { Some(repo) };
    state
        .policies
        .get(&scope)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))
}

fn verify_packages(
    authorization: &dyn HistoryAuthorization,
    context: &AuthorizationContext<'_>,
    packages: &[Package],
    seq: u64,
) -> Result<(), HistoryError> {
    for package in packages {
        match authorization.verify_package(context, package) {
            Some(true) => {}
            Some(false) => {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "authorization.package",
                    Some(seq),
                ));
            }
            None => {
                return Err(err(
                    HistoryErrorKind::NotEnabled,
                    "authorization.package",
                    Some(seq),
                ));
            }
        }
    }
    Ok(())
}

fn auth_context<'a>(
    row: &'a SuffixRow,
    repo: Option<&'a [u8; 16]>,
    payload: &'a [u8],
    policy: &'a PolicyState,
    journal: &'a [u8; 16],
) -> AuthorizationContext<'a> {
    AuthorizationContext {
        domain: &row.event.domain,
        journal,
        seq: row.seq,
        event_type: row.event.event_type,
        repo,
        subject_payload: payload,
        subject_tag: subject_tag(payload),
        prior_header_digest: &row.event.prev_header_hash,
        old_policy_payload: &policy.payload,
        old_policy_digest: &policy.digest,
        policy_epoch: policy.decoded.epoch,
    }
}

fn require_authorization(
    result: Option<bool>,
    field: &'static str,
    seq: u64,
) -> Result<(), HistoryError> {
    match result {
        Some(true) => Ok(()),
        Some(false) => Err(err(HistoryErrorKind::ScopeMismatch, field, Some(seq))),
        None => Err(err(HistoryErrorKind::NotEnabled, field, Some(seq))),
    }
}

fn authorize_occurrence(
    row: &SuffixRow,
    item: &PreimageItem,
    dictionary: &ProofPreimageDictionary,
    input: &HistoryInput<'_>,
    context: &AuthorizationContext<'_>,
) -> Result<(), HistoryError> {
    verify_packages(input.authorization, context, &item.packages, row.seq)?;
    require_authorization(
        input.authorization.verify_event(
            context,
            &row.event,
            &item.packages,
            items_at(dictionary, row.seq, PreimageForm::Evidence),
        ),
        "authorization.event",
        row.seq,
    )?;
    if row.event.event_type == EventType::RootActivated {
        require_authorization(
            input
                .authorization
                .verify_root_activation(context, &row.event, &item.packages),
            "authorization.root-activation",
            row.seq,
        )?;
    }
    Ok(())
}

#[doc(hidden)]
pub fn check_primary_slot(
    row_spec: &CarrierRow,
    item: &PreimageItem,
    envelope: &EnvelopeV2,
    pb: &ProjectionBody,
    hasher: &dyn NativeHasher,
    native: HashAlg,
    seq: u64,
) -> Result<(), HistoryError> {
    let generated = pb.actor.iter().all(|byte| *byte == 0);
    let role1 = item
        .packages
        .iter()
        .filter(|package| package.role == Role::OriginalSubject)
        .count();
    let role9 = item
        .packages
        .iter()
        .filter(|package| package.role == Role::ScopedArtifactPromotion)
        .count();
    let bad = match row_spec.slot {
        PrimarySlot::Generated => {
            !generated || !item.packages.is_empty() || !envelope.signature_hash.is_empty()
        }
        PrimarySlot::Role1Signer => generated || role1 != 1 || envelope.signature_hash.is_empty(),
        PrimarySlot::Role1PlusRole9 => {
            generated || role1 != 1 || role9 != 1 || envelope.signature_hash.is_empty()
        }
    };
    if bad {
        return Err(err(
            HistoryErrorKind::InvalidValue,
            "projection.primary-slot",
            Some(seq),
        ));
    }
    if row_spec.slot != PrimarySlot::Generated {
        let primary = item
            .packages
            .iter()
            .find(|package| package.role == Role::OriginalSubject)
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "projection.primary-slot",
                    Some(seq),
                )
            })?;
        if primary.signer.as_bytes() != &pb.actor {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.primary-signer",
                Some(seq),
            ));
        }
        if hash(
            hasher,
            native,
            &primary.sig,
            "projection.signatureHash",
            Some(seq),
        )? != envelope.signature_hash
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.signatureHash",
                Some(seq),
            ));
        }
        if row_spec.slot == PrimarySlot::Role1PlusRole9
            && item.packages.iter().any(|package| {
                package.role == Role::ScopedArtifactPromotion && package.signer != primary.signer
            })
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.promotion-signer",
                Some(seq),
            ));
        }
    }
    Ok(())
}

#[doc(hidden)]
pub fn check_projection_evidence(
    spec: &CarrierRow,
    item: &PreimageItem,
    dictionary: &ProofPreimageDictionary,
    native: HashAlg,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = item.seq;
    let minimum = spec
        .evidence
        .iter()
        .filter(|role| !role.conditional())
        .count();
    if item.evidence.len() < minimum {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "projection.required-evidence",
            Some(seq),
        ));
    }
    let mut required = Vec::new();
    let decoded = (|| -> Result<(), pqvcs_server_foundation::rec_codec::RecordError> {
        if spec.tag == pqvcs_server_ops_core::review_verdict::TAG {
            required.push(
                pqvcs_server_ops_core::review_verdict::ReviewVerdict::decode(&item.payload)?
                    .candidate,
            );
        } else if spec.tag == pqvcs_server_ops_core::hold_approval::TAG {
            required.push(
                pqvcs_server_ops_core::hold_approval::HoldApproval::decode(&item.payload)?.subject,
            );
        } else if spec.tag == pqvcs_server_ops_core::policy_receipt::TAG {
            let receipt =
                pqvcs_server_ops_core::policy_receipt::PolicyReceipt::decode(&item.payload)?;
            required.push(receipt.candidate);
            if !receipt.decision.hold_subject.is_empty() {
                required.push(TypedId {
                    alg: native,
                    digest: receipt.decision.hold_subject,
                });
            }
            required.extend(receipt.decision.used_votes);
        } else if spec.tag == pqvcs_server_ops_core::release_manifest::TAG {
            required.extend(
                pqvcs_server_ops_core::release_manifest::ReleaseManifest::decode(&item.payload)?
                    .evidence,
            );
        }
        Ok(())
    })();
    decoded.map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "projection.evidence-subject",
            e.offset,
            Some(seq),
        )
    })?;
    for id in required {
        if item.evidence.binary_search(&id).is_err() {
            return Err(err(
                HistoryErrorKind::Incomplete,
                "projection.required-evidence",
                Some(seq),
            ));
        }
        let occurrences = items_at(dictionary, seq, PreimageForm::Evidence);
        let at = occurrences
            .binary_search_by(|e| e.subject.cmp(&id))
            .map_err(|_| {
                err(
                    HistoryErrorKind::Incomplete,
                    "projection.required-evidence",
                    Some(seq),
                )
            })?;
        let evidence = occurrences.get(at).ok_or_else(|| {
            err(
                HistoryErrorKind::Incomplete,
                "projection.required-evidence",
                Some(seq),
            )
        })?;
        census.evidence.insert(evidence.key());
    }
    Ok(())
}

fn decode_time_material(bytes: &[u8], seq: u64) -> Result<(u64, u64, u64, TypedId), HistoryError> {
    let mut reader = Reader::new(bytes);
    let previous_ms = reader.u64().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.prevMs",
            e.offset,
            Some(seq),
        )
    })?;
    let close_ms = reader.u64().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.closeMs",
            e.offset,
            Some(seq),
        )
    })?;
    let epoch = reader.u64().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.policyEpoch",
            e.offset,
            Some(seq),
        )
    })?;
    let policy = reader.id().map_err(|e| {
        HistoryError::new(
            record_kind(e.kind),
            "closure.timeMaterial.policy",
            e.offset,
            Some(seq),
        )
    })?;
    reader.finish().map_err(|e| {
        HistoryError::new(
            HistoryErrorKind::TrailingBytes,
            "closure.timeMaterial",
            e.offset,
            Some(seq),
        )
    })?;
    if close_ms < previous_ms {
        return Err(err(
            HistoryErrorKind::MonotonicityViolation,
            "closure.timeMaterial.closeMs",
            Some(seq),
        ));
    }
    Ok((previous_ms, close_ms, epoch, policy))
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn validate_projection(
    row: &SuffixRow,
    pb: &ProjectionBody,
    dictionary: &ProofPreimageDictionary,
    state: &mut ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    if pb.journal_log != state.journal {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.journalLog",
            Some(seq),
        ));
    }
    if state.identity_size != pb.identity_size || state.identity_root != pb.identity_root {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.identity-position",
            Some(seq),
        ));
    }
    if row.event.event_type == EventType::IdentityCommitted && pb.repo_index != state.identity_size
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.identity-index",
            Some(seq),
        ));
    }
    let item = exactly_one(
        dictionary,
        seq,
        PreimageForm::ProjectedEntry,
        "preimage.projected-entry",
    )?;
    let closure_item = exactly_one(
        dictionary,
        seq,
        PreimageForm::PbClosure,
        "preimage.pb-closure",
    )?;

    let payload_digest = hash(
        input.hasher,
        state.native,
        &item.payload,
        "preimage.subject",
        Some(seq),
    )?;
    if item.subject.alg != state.native
        || item.subject.digest != payload_digest
        || item.subject.digest != pb.candidate
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.candidate",
            Some(seq),
        ));
    }
    let envelope_digest = hash(
        input.hasher,
        state.native,
        &item.envelope,
        "preimage.envelope",
        Some(seq),
    )?;
    if item.envelope.is_empty() || envelope_digest != pb.envelope_digest {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.envelopeDigest",
            Some(seq),
        ));
    }
    let envelope = envelope_v2::decode(&item.envelope, envelope_hash_kind(state.native))
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;

    let row_spec = projected_carrier::dispatch(row.event.event_type, subject_tag(&item.payload))
        .map_err(|_| {
            err(
                HistoryErrorKind::InvalidValue,
                "projection.subject-tag",
                Some(seq),
            )
        })?;
    check_primary_slot(
        row_spec,
        item,
        &envelope,
        pb,
        input.hasher,
        state.native,
        seq,
    )?;
    check_projection_evidence(row_spec, item, dictionary, state.native, census)?;
    if (pb.expected_head == pb.new_head) == row_spec.moves_main {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.head-movement",
            Some(seq),
        ));
    }
    if (row_spec.carrier == projected_carrier::CarrierKind::Identity) != (pb.repo == [0; 16]) {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.repo-scope",
            Some(seq),
        ));
    }
    if row_spec.carrier != projected_carrier::CarrierKind::Identity
        && !state.bindings.contains_key(&pb.repo)
    {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "projection.repo-binding",
            Some(seq),
        ));
    }
    if envelope.index != pb.repo_index
        || envelope.seq != seq
        || envelope.domain != row.event.domain
        || envelope.journal != state.journal
        || envelope.repo != pb.repo
        || envelope.entry_id != payload_digest
        || envelope.server_time_ms != pb.stamp
        || envelope.identity_size != pb.identity_size
        || envelope.identity_root != pb.identity_root
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.envelope-position",
            Some(seq),
        ));
    }

    let closure = ClosurePayload::decode(&closure_item.payload).map_err(|e| {
        HistoryError::new(
            preimage_kind(e.kind),
            "preimage.pb-closure",
            e.offset,
            Some(seq),
        )
    })?;
    let closure_subject = hash(
        input.hasher,
        state.native,
        &closure_item.payload,
        "preimage.pb-closure.subject",
        Some(seq),
    )?;
    if closure_item.subject.alg != state.native || closure_item.subject.digest != closure_subject {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "preimage.pb-closure.subject",
            Some(seq),
        ));
    }
    let decision_digest = hash(
        input.hasher,
        state.native,
        &closure.decision_tuple,
        "closure.decisionTuple",
        Some(seq),
    )?;
    let time_digest = hash(
        input.hasher,
        state.native,
        &closure.time_material,
        "closure.timeMaterial",
        Some(seq),
    )?;
    if decision_digest != pb.decision || envelope.time_ref != time_digest {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.closure-reference",
            Some(seq),
        ));
    }

    let policy = current_policy(state, pb.repo, seq)?.clone();
    if pb.policy != policy.digest || closure.policy_payload != policy.payload {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "projection.old-policy",
            Some(seq),
        ));
    }
    let (_open_ms, close_ms, time_epoch, time_policy) =
        decode_time_material(&closure.time_material, seq)?;
    if time_epoch != policy.decoded.epoch
        || time_policy.alg != state.native
        || time_policy.digest != policy.digest
        || close_ms != pb.stamp
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "closure.time-policy",
            Some(seq),
        ));
    }
    let object_digest = hash(
        input.hasher,
        state.native,
        &encode_id_list(&closure.objects),
        "closure.objects",
        Some(seq),
    )?;
    if object_digest != pb.object_closure {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "closure.objects",
            Some(seq),
        ));
    }
    let evidence_digest = hash(
        input.hasher,
        state.native,
        &evidence_preimage(&item.evidence, &item.packages),
        "preimage.evidence-set",
        Some(seq),
    )?;
    if evidence_digest != pb.evidence_set
        || envelope.evidence_ref != evidence_digest
        || envelope.policy_ref != policy.digest
    {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "preimage.evidence-set",
            Some(seq),
        ));
    }

    let context = auth_context(row, Some(&pb.repo), &item.payload, &policy, &state.journal);
    authorize_occurrence(row, item, dictionary, input, &context)?;

    if row.event.event_type == EventType::PolicyCommitted {
        let next = decode_policy(&item.payload, input.profiles, Some(seq))?;
        let mut prior = policy.decoded.clone();
        if prior.repo.is_none() && state.bindings.contains_key(&pb.repo) {
            prior.repo = Some(pb.repo);
        }
        next.check_successor(&prior, &policy.digest).map_err(|e| {
            HistoryError::new(
                record_kind(e.kind),
                "policy/v1.successor",
                e.offset,
                Some(seq),
            )
        })?;
        let next_state = policy_state(
            item.payload.clone(),
            input.profiles,
            input.hasher,
            state.native,
            Some(seq),
        )?;
        state.policies.insert(Some(pb.repo), next_state);
    }

    census.projected_entries.insert(item.key());
    census.closures.insert(closure_item.key());
    if row.event.event_type == EventType::ArtifactAccepted {
        census.statements.insert(item.subject.clone());
    }
    if row.event.event_type == EventType::IdentityCommitted {
        let next_size = state.identity_size.checked_add(1).ok_or_else(|| {
            err(
                HistoryErrorKind::MonotonicityViolation,
                "projection.identity-size",
                Some(seq),
            )
        })?;
        let (authenticated_size, authenticated_root) = input
            .authorization
            .advance_identity(
                &state.journal,
                seq,
                state.identity_size,
                &state.identity_root,
                &item.envelope,
            )
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::NotEnabled,
                    "projection.identity-append-proof",
                    Some(seq),
                )
            })?;
        if authenticated_size != next_size || authenticated_root.len() != state.native.width() {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "projection.identity-append-state",
                Some(seq),
            ));
        }
        state.identity_size = authenticated_size;
        state.identity_root = authenticated_root;
    }
    Ok(())
}

fn unsigned_sidecar(header: &[u8]) -> &[u8] {
    header
        .len()
        .checked_sub(52)
        .and_then(|end| header.get(..end))
        .unwrap_or(&[])
}

#[doc(hidden)]
pub fn validate_sidecar_shape<'a>(
    row: &SuffixRow,
    payload: &[u8],
    auth_digest: [u8; 48],
    dictionary: &'a ProofPreimageDictionary,
    _state: &ReplayState,
    input: &HistoryInput<'_>,
) -> Result<&'a PreimageItem, HistoryError> {
    let seq = row.seq;
    let item = exactly_one(
        dictionary,
        seq,
        PreimageForm::JournalSidecar,
        "preimage.journal-sidecar",
    )?;
    if item.payload != payload {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "journal-sidecar.payload",
            Some(seq),
        ));
    }
    let commitment = if let Body::RootActivated(body) = &row.event.body {
        let old =
            pqvcs_server_identity::root_transition::root_package_bytes(&body.old_root_package)
                .map_err(|_| {
                    err(
                        HistoryErrorKind::InvalidValue,
                        "root-activation.old-package",
                        Some(seq),
                    )
                })?;
        let new =
            pqvcs_server_identity::root_transition::root_package_bytes(&body.new_root_package)
                .map_err(|_| {
                    err(
                        HistoryErrorKind::InvalidValue,
                        "root-activation.new-package",
                        Some(seq),
                    )
                })?;
        pqvcs_server_identity::root_transition::package_list_bytes(&old, &new)
    } else {
        encode_package_list(&item.packages)
    };
    let digest = hash(
        input.hasher,
        HashAlg::Sha384,
        &commitment,
        "journal-sidecar.auth",
        Some(seq),
    )?;
    if digest != auth_digest {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "journal-sidecar.authDigest",
            Some(seq),
        ));
    }
    Ok(item)
}

#[doc(hidden)]
pub fn validate_sidecar(
    row: &SuffixRow,
    payload: &[u8],
    auth_digest: [u8; 48],
    dictionary: &ProofPreimageDictionary,
    state: &ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    let item = validate_sidecar_shape(row, payload, auth_digest, dictionary, state, input)?;
    let policy = state
        .policies
        .get(&None)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))?;
    let context = auth_context(row, None, payload, policy, &state.journal);
    authorize_occurrence(row, item, dictionary, input, &context)?;
    census.journal_sidecars.insert(item.key());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn validate_domain_policy(
    row: &SuffixRow,
    journal: [u8; 16],
    policy_payload: &[u8],
    auth_digest: [u8; 48],
    dictionary: &ProofPreimageDictionary,
    state: &mut ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    if journal != state.journal {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "policy.journal",
            Some(seq),
        ));
    }
    let item = validate_sidecar_shape(row, policy_payload, auth_digest, dictionary, state, input)?;
    let old = state
        .policies
        .get(&None)
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))?
        .clone();
    let context = auth_context(row, None, policy_payload, &old, &state.journal);
    authorize_occurrence(row, item, dictionary, input, &context)?;
    let next = decode_policy(policy_payload, input.profiles, Some(seq))?;
    next.check_successor(&old.decoded, &old.digest)
        .map_err(|e| {
            HistoryError::new(
                record_kind(e.kind),
                "policy/v1.successor",
                e.offset,
                Some(seq),
            )
        })?;
    let next_state = policy_state(
        policy_payload.to_vec(),
        input.profiles,
        input.hasher,
        state.native,
        Some(seq),
    )?;
    state.policies.insert(None, next_state);
    census.journal_sidecars.insert(item.key());
    Ok(())
}

#[allow(clippy::too_many_arguments)]
#[doc(hidden)]
pub fn validate_receipt(
    row: &SuffixRow,
    land_seq: u64,
    receipt_envelope: &[u8],
    dictionary: &ProofPreimageDictionary,
    state: &ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
    manifest_seq: u64,
) -> Result<(), HistoryError> {
    let seq = row.seq;
    if land_seq.checked_add(1) != Some(seq) {
        return Err(err(
            HistoryErrorKind::MonotonicityViolation,
            "issuance-seal.landSeq",
            Some(seq),
        ));
    }
    if receipt_envelope.is_empty() {
        return Err(err(
            HistoryErrorKind::InvalidValue,
            "issuance-seal.receiptEnvelope",
            Some(seq),
        ));
    }
    if manifest_seq.checked_add(1) != Some(seq) {
        let item = exactly_one(
            dictionary,
            seq,
            PreimageForm::NonTargetReceipt,
            "preimage.non-target-receipt",
        )?;
        let role1 = item
            .packages
            .iter()
            .filter(|package| package.role == Role::OriginalSubject)
            .count();
        if role1 != 1 {
            return Err(err(
                HistoryErrorKind::InvalidValue,
                "non-target-receipt.role1",
                Some(seq),
            ));
        }
        let primary = item
            .packages
            .iter()
            .find(|package| package.role == Role::OriginalSubject)
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "non-target-receipt.role1",
                    Some(seq),
                )
            })?;
        let payload_hash = hash(
            input.hasher,
            state.native,
            &item.payload,
            "receipt.payload",
            Some(seq),
        )?;
        let signature_hash = hash(
            input.hasher,
            state.native,
            &primary.sig,
            "receipt.signature",
            Some(seq),
        )?;
        let envelope = envelope_v2::decode(receipt_envelope, envelope_hash_kind(state.native))
            .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        if envelope.entry_id != payload_hash
            || envelope.signature_hash != signature_hash
            || item.subject.alg != state.native
            || item.subject.digest != payload_hash
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "non-target-receipt.envelope",
                Some(seq),
            ));
        }
        let prefix = input
            .authorization
            .receipt_prefix(&state.domain, &state.journal, land_seq)
            .ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "non-target-receipt.prefix",
                    Some(seq),
                )
            })?;
        let land = envelope_v2::decode(&prefix.land_envelope, envelope_hash_kind(state.native))
            .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        let land_hash = hash(
            input.hasher,
            state.native,
            &prefix.land_envelope,
            "receipt.land",
            Some(seq),
        )?;
        let Body::Projection(pb) = &prefix.land_event.body else {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "receipt.land",
                Some(seq),
            ));
        };
        if prefix.land_event.domain != state.domain
            || pb.journal_log != state.journal
            || pb.envelope_digest != land_hash
            || pb.candidate != land.entry_id
            || pb.repo != land.repo
            || prefix.land_event.seq != land_seq
            || prefix.prefix_root.len() != state.native.width()
        {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "receipt.land",
                Some(seq),
            ));
        }
        let repo_log = state.bindings.get(&land.repo).ok_or_else(|| {
            err(
                HistoryErrorKind::Incomplete,
                "receipt.repo-binding",
                Some(seq),
            )
        })?;
        let receipt = pqvcs_server_ops_core::land_receipt::decode(
            &item.payload,
            input.profiles,
            &pqvcs_server_ops_core::land_receipt::ReceiptPin {
                domain: state.domain,
                journal_log: state.journal,
                repo: land.repo,
                repo_log: *repo_log,
            },
        )
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        crate::issuance_seal::check_seal(&crate::issuance_seal::SealCheck {
            land_event: &prefix.land_event,
            land_envelope: &land,
            land_hash: &land_hash,
            seal: Some(&row.event),
            receipt: &receipt,
            native: envelope_hash_kind(state.native),
            receipt_payload_hash: &payload_hash,
            receipt_signature_hash: &signature_hash,
            prefix_root: &prefix.prefix_root,
        })
        .map_err(|e| HistoryError::new(wire_kind(e.kind), e.field, e.offset, Some(seq)))?;
        let policy = state
            .policies
            .get(&None)
            .ok_or_else(|| err(HistoryErrorKind::Incomplete, "policy.state", Some(seq)))?;
        let context = auth_context(row, None, &item.payload, policy, &state.journal);
        authorize_occurrence(row, item, dictionary, input, &context)?;
        census.non_target_receipts.insert(item.key());
    }
    Ok(())
}

#[doc(hidden)]
pub fn install_bound_repo_policy(
    binding_payload: &[u8],
    row: &SuffixRow,
    state: &mut ReplayState,
    _input: &HistoryInput<'_>,
) -> Result<(), HistoryError> {
    use pqvcs_server_identity::repo_binding::{Ctx, Expect, HashAlgorithm, PayloadId, RepoBinding};
    let seq = Some(row.seq);
    // Read only the routing fields; the pinned decoder validates the full record.
    let mut reader = Reader::new(binding_payload);
    let routing = (|| -> Result<_, pqvcs_server_foundation::rec_codec::RecordError> {
        reader.tag(pqvcs_server_identity::repo_binding::TAG)?;
        reader.b_exact(16)?;
        reader.b_exact(16)?;
        let repo: [u8; 16] = reader.b_exact(16)?.bytes.try_into().map_err(|_| {
            pqvcs_server_foundation::rec_codec::RecordError::new(
                pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed,
                0,
            )
        })?;
        let log: [u8; 16] = reader.b_exact(16)?.bytes.try_into().map_err(|_| {
            pqvcs_server_foundation::rec_codec::RecordError::new(
                pqvcs_server_foundation::rec_codec::RecordErrorKind::Malformed,
                0,
            )
        })?;
        Ok((repo, log))
    })()
    .map_err(|e| HistoryError::new(record_kind(e.kind), "repo-binding.ctx", e.offset, seq))?;
    let (repo, target_log) = routing;
    let expect = Expect {
        ctx: Ctx {
            domain: state.domain,
            journal: state.journal,
            repo,
            target_log,
            policy_epoch: state.genesis_policy.decoded.epoch,
        },
        genesis_template: PayloadId {
            algorithm: match state.native {
                HashAlg::Sha384 => HashAlgorithm::Sha384,
                HashAlg::Sha512 => HashAlgorithm::Sha512,
            },
            digest: state.genesis_policy.digest.clone(),
        },
        genesis_region: state.genesis_region.clone(),
        repo_already_bound: state.bindings.contains_key(&repo),
        target_log_already_bound: state.bindings.values().any(|log| *log == target_log),
    };
    RepoBinding::decode(binding_payload, &expect).map_err(|e| {
        use pqvcs_server_identity::repo_binding::ErrorLabel as K;
        let kind = match e.label {
            K::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
            K::Truncated => HistoryErrorKind::Truncated,
            K::TrailingBytes => HistoryErrorKind::TrailingBytes,
            K::Malformed => HistoryErrorKind::Malformed,
            K::NotEnabled => HistoryErrorKind::NotEnabled,
            _ => HistoryErrorKind::InvalidValue,
        };
        HistoryError::new(kind, e.field, e.offset, seq)
    })?;
    if repo == [0; 16] || state.policies.contains_key(&Some(repo)) {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "repo-binding.repo",
            seq,
        ));
    }
    // Inheritance retains the exact epoch-zero template bytes and digest.
    // The binding, rather than a synthesized policy payload, supplies the scope.
    state
        .policies
        .insert(Some(repo), state.genesis_policy.clone());
    state.bindings.insert(repo, target_log);
    Ok(())
}

#[doc(hidden)]
pub fn initialize_state(
    first: &SuffixRow,
    input: &HistoryInput<'_>,
) -> Result<ReplayState, HistoryError> {
    match input.start {
        ReplayStart::Cold => {
            if first.seq != 0 || first.event.event_type != EventType::AuthorityGenesis {
                return Err(err(
                    HistoryErrorKind::InvalidValue,
                    "replay-start.cold",
                    Some(first.seq),
                ));
            }
            let Body::Genesis(genesis) = &first.event.body else {
                return Err(err(
                    HistoryErrorKind::InvalidValue,
                    "genesis.body",
                    Some(first.seq),
                ));
            };
            let native = match genesis.native_hash.as_slice() {
                b"sha384" => HashAlg::Sha384,
                b"sha512" => HashAlg::Sha512,
                _ => {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "genesis.nativeHash",
                        Some(first.seq),
                    ))
                }
            };
            let policy = policy_state(
                genesis.initial_repo_policy.clone(),
                input.profiles,
                input.hasher,
                native,
                Some(first.seq),
            )?;
            if policy.decoded.domain != first.event.domain
                || policy.decoded.repo.is_some()
                || policy.decoded.epoch != 0
            {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "genesis.policy-scope",
                    Some(first.seq),
                ));
            }
            let mut policies = BTreeMap::new();
            policies.insert(None, policy.clone());
            Ok(ReplayState {
                native,
                domain: first.event.domain,
                journal: genesis.journal_log,
                genesis_policy: policy,
                genesis_region: genesis.region_tag.clone(),
                bindings: BTreeMap::new(),
                identity_size: 0,
                identity_root: hash(input.hasher, native, b"", "identity.empty-root", Some(0))?,
                policies,
            })
        }
        ReplayStart::Warm(warm) => {
            if first.seq == 0
                || warm.first_seq != first.seq
                || warm.prior_header_digest != first.event.prev_header_hash
                || warm.prior_header_digest.len() != warm.native_hash.width()
                || warm.identity_root.len() != warm.native_hash.width()
            {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "replay-start.warm",
                    Some(first.seq),
                ));
            }
            let genesis_policy = policy_state(
                warm.genesis_policy_payload.clone(),
                input.profiles,
                input.hasher,
                warm.native_hash,
                Some(first.seq),
            )?;
            if genesis_policy.decoded.domain != warm.domain
                || genesis_policy.decoded.repo.is_some()
                || genesis_policy.decoded.epoch != 0
            {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "replay-start.genesis-policy",
                    Some(first.seq),
                ));
            }
            let mut logs = std::collections::BTreeSet::new();
            if warm
                .bindings
                .iter()
                .any(|(repo, log)| *repo == [0; 16] || !logs.insert(*log))
            {
                return Err(err(
                    HistoryErrorKind::InvalidValue,
                    "replay-start.bindings",
                    Some(first.seq),
                ));
            }
            let mut policies = BTreeMap::new();
            for snapshot in &warm.policies {
                let state = policy_state(
                    snapshot.payload.clone(),
                    input.profiles,
                    input.hasher,
                    warm.native_hash,
                    Some(first.seq),
                )?;
                let inherited = snapshot
                    .repo
                    .is_some_and(|repo| warm.bindings.contains_key(&repo))
                    && snapshot.payload == warm.genesis_policy_payload;
                if state.decoded.domain != warm.domain
                    || (state.decoded.repo != snapshot.repo && !inherited)
                {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "replay-start.policy-scope",
                        Some(first.seq),
                    ));
                }
                if policies.insert(snapshot.repo, state).is_some() {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "replay-start.policy-scope",
                        Some(first.seq),
                    ));
                }
            }
            if !policies.contains_key(&None)
                || warm
                    .bindings
                    .keys()
                    .any(|repo| !policies.contains_key(&Some(*repo)))
            {
                return Err(err(
                    HistoryErrorKind::Incomplete,
                    "replay-start.policy",
                    Some(first.seq),
                ));
            }
            Ok(ReplayState {
                native: warm.native_hash,
                domain: warm.domain,
                journal: warm.journal,
                genesis_policy,
                genesis_region: warm.genesis_region.clone(),
                bindings: warm.bindings.clone(),
                identity_size: warm.identity_size,
                identity_root: warm.identity_root.clone(),
                policies,
            })
        }
    }
}

#[doc(hidden)]
pub fn header_digest(
    hasher: &dyn NativeHasher,
    native: HashAlg,
    row: &SuffixRow,
) -> Result<Vec<u8>, HistoryError> {
    let end = 65usize.saturating_add(native.width());
    let prefix = row.header.get(..end).ok_or_else(|| {
        err(
            HistoryErrorKind::Malformed,
            "authority-event.header",
            Some(row.seq),
        )
    })?;
    hash(
        hasher,
        native,
        prefix,
        "authority-event.header",
        Some(row.seq),
    )
}

#[doc(hidden)]
pub fn validate_stop(
    row: &SuffixRow,
    stop_payload: &(Vec<u8>, Vec<u8>),
    dictionary: &ProofPreimageDictionary,
    state: &ReplayState,
    input: &HistoryInput<'_>,
    census: &mut DependencyCensus,
) -> Result<(), HistoryError> {
    let wanted_alg = match stop_payload.0.as_slice() {
        b"sha384" => HashAlg::Sha384,
        b"sha512" => HashAlg::Sha512,
        _ => {
            return Err(err(
                HistoryErrorKind::InvalidValue,
                "stop-disposition.policy",
                Some(row.seq),
            ))
        }
    };
    let evidence = items_at(dictionary, row.seq, PreimageForm::Evidence);
    if evidence.len() != 1 {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "stop-disposition.payload",
            Some(row.seq),
        ));
    }
    let item = evidence.first().ok_or_else(|| {
        err(
            HistoryErrorKind::Incomplete,
            "stop-disposition.payload",
            Some(row.seq),
        )
    })?;
    require_authorization(
        input.authorization.verify_stop_disposition(
            &row.event,
            stop_payload,
            evidence,
            &state.domain,
            &state.journal,
        ),
        "stop-disposition.authorization",
        row.seq,
    )?;
    if item.subject.alg != wanted_alg || item.subject.digest != stop_payload.1 {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "stop-disposition.payload",
            Some(row.seq),
        ));
    }
    census.evidence.insert(item.key());
    Ok(())
}

/// Verifies capsule sections 5 and 6 as one bounded history proof.
pub fn verify_history(
    capsule: &Capsule<'_>,
    input: &HistoryInput<'_>,
) -> Result<VerifiedHistory, HistoryError> {
    let rows = decode_rows(capsule, input.profiles)?;
    let dictionary = decode_dictionary(capsule)?;
    let first = rows
        .first()
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section5.rows", None))?;
    let mut state = initialize_state(first, input)?;
    if capsule.manifest.domain != state.domain {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "manifest.domain",
            None,
        ));
    }
    let mut census = DependencyCensus::default();
    let mut first_seq = 0;
    let mut last_seq: u64 = 0;

    for (position, row) in rows.iter().enumerate() {
        if row.event.domain != state.domain {
            return Err(err(
                HistoryErrorKind::ScopeMismatch,
                "authority-event.domain",
                Some(row.seq),
            ));
        }
        if position == 0 {
            first_seq = row.seq;
        } else {
            let expected = last_seq.checked_add(1).ok_or_else(|| {
                err(
                    HistoryErrorKind::MonotonicityViolation,
                    "section5.seq",
                    Some(row.seq),
                )
            })?;
            if row.seq != expected {
                return Err(err(
                    HistoryErrorKind::Incomplete,
                    "section5.seq",
                    Some(expected),
                ));
            }
            let prior = rows.get(position.saturating_sub(1)).ok_or_else(|| {
                err(
                    HistoryErrorKind::Incomplete,
                    "section5.previous",
                    Some(row.seq),
                )
            })?;
            let digest = header_digest(input.hasher, state.native, prior)?;
            if row.event.prev_header_hash != digest {
                return Err(err(
                    HistoryErrorKind::ScopeMismatch,
                    "authority-event.prevHeaderHash",
                    Some(row.seq),
                ));
            }
        }
        last_seq = row.seq;
        if position == 0 {
            match input.start {
                ReplayStart::Cold if !row.event.prev_header_hash.is_empty() => {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "genesis.prevHeaderHash",
                        Some(row.seq),
                    ));
                }
                _ => {}
            }
        }

        match &row.event.body {
            Body::Genesis(_) => {
                if position != 0 || row.seq != 0 {
                    return Err(err(
                        HistoryErrorKind::InvalidValue,
                        "genesis.position",
                        Some(row.seq),
                    ));
                }
            }
            Body::Projection(pb) | Body::Policy(PolicyBody::Repo(pb)) => {
                validate_projection(row, pb, &dictionary, &mut state, input, &mut census)?;
            }
            Body::Policy(PolicyBody::Domain {
                journal,
                policy_payload,
                auth_digest,
            }) => {
                validate_domain_policy(
                    row,
                    *journal,
                    policy_payload,
                    *auth_digest,
                    &dictionary,
                    &mut state,
                    input,
                    &mut census,
                )?;
            }
            Body::LogKeyLifecycle(body) => {
                if body.journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "log-key.journal",
                        Some(row.seq),
                    ));
                }
                validate_sidecar(
                    row,
                    unsigned_sidecar(&row.header),
                    body.auth_digest,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
            }
            Body::RepoBound {
                journal,
                binding_payload,
                auth_digest,
            } => {
                if *journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "repo-binding.journal",
                        Some(row.seq),
                    ));
                }
                validate_sidecar(
                    row,
                    binding_payload,
                    *auth_digest,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
                install_bound_repo_policy(binding_payload, row, &mut state, input)?;
            }
            Body::IssuanceSealed {
                land_seq,
                receipt_envelope,
            } => {
                validate_receipt(
                    row,
                    *land_seq,
                    receipt_envelope,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                    capsule.manifest.seq,
                )?;
            }
            Body::RootActivated(body) => {
                if body.journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "root-activation.journal",
                        Some(row.seq),
                    ));
                }
                validate_sidecar(
                    row,
                    unsigned_sidecar(&row.header),
                    body.auth_digest,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
            }
            Body::StopDisposition(body) => {
                if body.journal != state.journal {
                    return Err(err(
                        HistoryErrorKind::ScopeMismatch,
                        "stop-disposition.journal",
                        Some(row.seq),
                    ));
                }
                validate_stop(
                    row,
                    &body.stop_payload,
                    &dictionary,
                    &state,
                    input,
                    &mut census,
                )?;
            }
        }
    }

    if first_seq > input.required_cover_seq || last_seq < input.required_cover_seq {
        return Err(err(
            HistoryErrorKind::Incomplete,
            "section5.required-cover",
            Some(input.required_cover_seq),
        ));
    }
    if capsule.manifest.seq < first_seq || capsule.manifest.seq > last_seq {
        return Err(err(
            HistoryErrorKind::ScopeMismatch,
            "manifest.seq",
            Some(capsule.manifest.seq),
        ));
    }

    verify_dictionary(&dictionary, &capsule.manifest, &census, input.hasher).map_err(|e| {
        let kind = match e.kind {
            PreimageErrorKind::Incomplete | PreimageErrorKind::RegistryIncomplete => {
                HistoryErrorKind::Incomplete
            }
            PreimageErrorKind::NotEnabled => HistoryErrorKind::NotEnabled,
            PreimageErrorKind::Truncated => HistoryErrorKind::Truncated,
            PreimageErrorKind::TrailingBytes => HistoryErrorKind::TrailingBytes,
            PreimageErrorKind::Malformed => HistoryErrorKind::Malformed,
            PreimageErrorKind::ScopeMismatch => HistoryErrorKind::ScopeMismatch,
            _ => HistoryErrorKind::InvalidValue,
        };
        HistoryError::new(kind, "proof-preimage.census", e.offset, None)
    })?;

    let last_row = rows
        .last()
        .ok_or_else(|| err(HistoryErrorKind::Incomplete, "section5.rows", None))?;
    let end_header_digest = header_digest(input.hasher, state.native, last_row)?;
    let end_first_seq = last_seq.checked_add(1).ok_or_else(|| {
        err(
            HistoryErrorKind::MonotonicityViolation,
            "section5.seq",
            Some(last_seq),
        )
    })?;
    let end_start = WarmStart {
        domain: state.domain,
        journal: state.journal,
        genesis_policy_payload: state.genesis_policy.payload.clone(),
        genesis_region: state.genesis_region.clone(),
        bindings: state.bindings.clone(),
        first_seq: end_first_seq,
        native_hash: state.native,
        prior_header_digest: end_header_digest,
        identity_size: state.identity_size,
        identity_root: state.identity_root.clone(),
        policies: state
            .policies
            .iter()
            .map(|(scope, policy)| PolicySnapshot {
                repo: *scope,
                payload: policy.payload.clone(),
            })
            .collect(),
    };
    let warm_start = match input.start {
        ReplayStart::Cold => None,
        ReplayStart::Warm(warm) => Some(warm.clone()),
    };
    let final_policies = state
        .policies
        .into_iter()
        .map(|(scope, policy)| (scope, policy.payload))
        .collect();
    Ok(VerifiedHistory {
        first_seq,
        last_seq,
        event_count: rows.len(),
        dictionary,
        census,
        final_policies,
        warm_start,
        end_start,
    })
}
