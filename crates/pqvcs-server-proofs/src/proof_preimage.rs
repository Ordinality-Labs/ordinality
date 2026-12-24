//! Proof-preimage dictionary codec and dependency census (task 1.73).
//!
//! The kind-2 capsule stores preimages in section 6 and raw or redacted CAS
//! objects in section 12.  This module implements their canonical nested
//! grammars from design.md "Capsule roles and verifier order":
//!
//! ```text
//! section6 item = U(seq) || U(form) || ID(subject) || B(payload)
//!               || B(envelope) || L(package) || L(ID(evidence))
//! form5 payload = L(ID(object)) || B(decisionTuple)
//!               || B(timeMaterial) || B(policyPayload)
//! section12 item = ID(original) || U(variant) || B(content)
//! ```
//!
//! Section 6 items are sorted by `(seq, form, encoded ID)` and section 12
//! items by encoded original ID. Width-zero byte strings and lists are real
//! encoded values (`B(empty)` and `L(empty)`), never omitted bytes. Form-shape
//! rules are enforced locally: forms 2 and 3 have empty envelope/evidence
//! fields, form 4 additionally carries exactly one role-1 package, and form 5
//! has empty envelope, package and evidence fields plus the closure payload
//! grammar above. Signature validity, authorization, replay and marker-policy
//! verification remain with the later section-verifier tasks.
//!
//! The census verifier is deliberately sans-I/O and hash-implementation-free.
//! A caller supplies the externally derived occurrence census and a
//! [`NativeHasher`]. The verifier checks exact occurrence and object coverage:
//! a missing supplied preimage or object is [`PreimageErrorKind::Incomplete`],
//! a required object absent from the manifest registry is
//! [`PreimageErrorKind::RegistryIncomplete`], and every orphan or otherwise
//! unreferenced input is [`PreimageErrorKind::UnusedInput`]. No raw payload is
//! carried in an error.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use pqvcs_server_foundation::id::Digest48;
use pqvcs_server_foundation::rec_codec::{
    put_b, put_id, put_id_list, put_n, put_u64, HashAlg, RecordError, RecordErrorKind, TypedId,
    MAX_LIST_ITEMS,
};
use pqvcs_server_foundation::wire::{Reader, WireError, WireErrorKind};
use pqvcs_server_identity::endorsement::{Package, Role, MAX_PACKAGES, MAX_SIG_ALG_BYTES};
use pqvcs_server_identity::sign::MAX_SIGNATURE_BYTES;
use pqvcs_server_ops::redacted::{CapsuleItem, CapsuleItemRef, CapsuleVariant, Redacted};
use pqvcs_wire::capsule::{Capsule, Id as CapsuleId, Manifest};

/// A section-6 preimage form.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreimageForm {
    /// Form 1: a projected identity, repository or artifact-log entry.
    ProjectedEntry,
    /// Form 2: a journal-only detached-authority sidecar.
    JournalSidecar,
    /// Form 3: a non-CAS evidence preimage consumed at `seq`.
    Evidence,
    /// Form 4: a signed receipt for a non-target issuance seal.
    NonTargetReceipt,
    /// Form 5: the projection-body closure preimage at `seq`.
    PbClosure,
}

impl PreimageForm {
    /// Wire discriminant.
    pub const fn code(self) -> u64 {
        match self {
            Self::ProjectedEntry => 1,
            Self::JournalSidecar => 2,
            Self::Evidence => 3,
            Self::NonTargetReceipt => 4,
            Self::PbClosure => 5,
        }
    }

    fn from_code(code: u64) -> Option<Self> {
        Some(match code {
            1 => Self::ProjectedEntry,
            2 => Self::JournalSidecar,
            3 => Self::Evidence,
            4 => Self::NonTargetReceipt,
            5 => Self::PbClosure,
            _ => return None,
        })
    }
}

/// The occurrence key `(seq, form, subject)` of one section-6 item.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct OccurrenceKey {
    /// Consuming or containing journal sequence.
    pub seq: u64,
    /// Section-6 form.
    pub form: PreimageForm,
    /// Typed native payload ID.
    pub subject: TypedId,
}

/// Census input derived by the replay/projection owner.
///
/// The first five sets name required section-6 occurrences. `evidence` is for
/// direct form-3 references (for example a type-12 stop payload); evidence IDs
/// referenced by a required form-1 item are added automatically. `objects` is
/// for CAS dependencies already established by the caller; object IDs in every
/// required form-5 closure payload are added automatically. `statements` is
/// the exact required statement registry compared with the capsule manifest.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct DependencyCensus {
    /// Required form-1 projected-entry occurrences.
    pub projected_entries: BTreeSet<OccurrenceKey>,
    /// Required form-2 journal-only sidecar occurrences.
    pub journal_sidecars: BTreeSet<OccurrenceKey>,
    /// Required direct form-3 evidence occurrences.
    pub evidence: BTreeSet<OccurrenceKey>,
    /// Required form-4 non-target receipt occurrences.
    pub non_target_receipts: BTreeSet<OccurrenceKey>,
    /// Required form-5 PB-closure occurrences.
    pub closures: BTreeSet<OccurrenceKey>,
    /// Additional required raw/redacted CAS object IDs.
    pub objects: BTreeSet<TypedId>,
    /// Required statement payload IDs in the manifest.
    pub statements: BTreeSet<TypedId>,
}

/// The dependency or input class named by a census error.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InputRef {
    /// A whole capsule section.
    Section(u64),
    /// A section-6 occurrence.
    Preimage(OccurrenceKey),
    /// A raw/redacted CAS object ID.
    Object(TypedId),
    /// A statement payload ID.
    Statement(TypedId),
}

/// Why proof-preimage input was refused or remains incomplete.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PreimageErrorKind {
    /// The bytes do not belong to the expected nested grammar.
    UnknownRecord,
    /// The verifier lacks a needed hash capability.
    NotEnabled,
    /// Input ends inside a field.
    Truncated,
    /// Bytes remain after a complete value.
    TrailingBytes,
    /// A length, count or width is malformed or exceeds a bound.
    Malformed,
    /// A discriminant, ordering, duplicate, shape or canonical value is invalid.
    InvalidValue,
    /// A hash commitment or repeated reference does not match.
    ScopeMismatch,
    /// A required preimage or object was registered but its bytes are absent.
    Incomplete,
    /// The dependency registry/manifest does not register a required dependency.
    RegistryIncomplete,
    /// An input is not consumed by the complete dependency census.
    UnusedInput,
}

impl PreimageErrorKind {
    /// Stable machine-readable refusal code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::UnknownRecord => "ERR_PREIMAGE_UNKNOWN_RECORD",
            Self::NotEnabled => "ERR_PREIMAGE_NOT_ENABLED",
            Self::Truncated => "ERR_PREIMAGE_TRUNCATED",
            Self::TrailingBytes => "ERR_PREIMAGE_TRAILING_BYTES",
            Self::Malformed => "ERR_PREIMAGE_MALFORMED",
            Self::InvalidValue => "ERR_PREIMAGE_INVALID_VALUE",
            Self::ScopeMismatch => "ERR_PREIMAGE_SCOPE_MISMATCH",
            Self::Incomplete => "ERR_PREIMAGE_INCOMPLETE",
            Self::RegistryIncomplete => "ERR_PREIMAGE_REGISTRY_INCOMPLETE",
            Self::UnusedInput => "ERR_PREIMAGE_UNUSED_INPUT",
        }
    }
}

/// A codec or census failure. Codec offsets are offsets in the value being
/// decoded; census and hash failures are state/identity errors at offset 0.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreimageError {
    /// Refusal label.
    pub kind: PreimageErrorKind,
    /// Byte offset for a codec failure, zero for state errors.
    pub offset: usize,
    /// Dependency involved when one can be named without carrying payload bytes.
    pub reference: Option<InputRef>,
}

impl PreimageError {
    fn new(kind: PreimageErrorKind, offset: usize) -> Self {
        Self {
            kind,
            offset,
            reference: None,
        }
    }

    fn with_ref(kind: PreimageErrorKind, reference: InputRef) -> Self {
        Self {
            kind,
            offset: 0,
            reference: Some(reference),
        }
    }

    /// Stable machine-readable refusal code.
    pub const fn code(&self) -> &'static str {
        self.kind.code()
    }
}

impl fmt::Display for PreimageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at byte {}", self.kind.code(), self.offset)
    }
}

impl std::error::Error for PreimageError {}

fn invalid() -> PreimageError {
    PreimageError::new(PreimageErrorKind::InvalidValue, 0)
}

fn malformed() -> PreimageError {
    PreimageError::new(PreimageErrorKind::Malformed, 0)
}

fn lift_wire(error: WireError) -> PreimageError {
    let kind = match error.kind {
        WireErrorKind::UnknownRecord => PreimageErrorKind::UnknownRecord,
        WireErrorKind::NotEnabled => PreimageErrorKind::NotEnabled,
        WireErrorKind::Truncated => PreimageErrorKind::Truncated,
        WireErrorKind::TrailingBytes => PreimageErrorKind::TrailingBytes,
        WireErrorKind::Malformed => PreimageErrorKind::Malformed,
        WireErrorKind::InvalidValue => PreimageErrorKind::InvalidValue,
        WireErrorKind::ScopeMismatch => PreimageErrorKind::ScopeMismatch,
        WireErrorKind::MonotonicityViolation | WireErrorKind::NonAdjacentSeal => {
            PreimageErrorKind::InvalidValue
        }
    };
    PreimageError::new(kind, error.offset)
}

fn lift_record(error: RecordError) -> PreimageError {
    let kind = match error.kind {
        RecordErrorKind::UnknownRecord => PreimageErrorKind::UnknownRecord,
        RecordErrorKind::NotEnabled => PreimageErrorKind::NotEnabled,
        RecordErrorKind::Truncated => PreimageErrorKind::Truncated,
        RecordErrorKind::TrailingBytes => PreimageErrorKind::TrailingBytes,
        RecordErrorKind::Malformed => PreimageErrorKind::Malformed,
        RecordErrorKind::InvalidValue => PreimageErrorKind::InvalidValue,
        RecordErrorKind::ScopeMismatch => PreimageErrorKind::ScopeMismatch,
        RecordErrorKind::MonotonicityViolation | RecordErrorKind::Incomplete => {
            PreimageErrorKind::InvalidValue
        }
    };
    PreimageError::new(kind, error.offset)
}

fn lift_record_at(error: RecordError, base: usize) -> PreimageError {
    let mut lifted = lift_record(error);
    lifted.offset = base.saturating_add(lifted.offset);
    lifted
}

fn valid_typed_id(id: &TypedId) -> bool {
    id.digest.len() == id.alg.width()
}

fn validate_typed_id(id: &TypedId) -> Result<(), PreimageError> {
    if valid_typed_id(id) {
        Ok(())
    } else {
        Err(malformed())
    }
}

/// Canonical encoded bytes of one typed ID (`B(alg)||B(digest)`).
pub fn encoded_typed_id(id: &TypedId) -> Result<Vec<u8>, PreimageError> {
    validate_typed_id(id)?;
    let mut out = Vec::new();
    put_id(&mut out, id).map_err(lift_record)?;
    Ok(out)
}

fn validate_sorted_ids(ids: &[TypedId]) -> Result<(), PreimageError> {
    if ids.len() > MAX_LIST_ITEMS {
        return Err(malformed());
    }
    let mut previous: Option<Vec<u8>> = None;
    for id in ids {
        let encoded = encoded_typed_id(id)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(invalid());
        }
        previous = Some(encoded);
    }
    Ok(())
}

fn validate_packages(packages: &[Package]) -> Result<(), PreimageError> {
    if packages.len() > MAX_PACKAGES {
        return Err(malformed());
    }
    let mut previous: Option<(u64, [u8; 48])> = None;
    for package in packages {
        if package.sig_alg.is_empty()
            || package.sig.is_empty()
            || package.sig_alg.len() > MAX_SIG_ALG_BYTES
            || package.sig.len() > MAX_SIGNATURE_BYTES
        {
            return Err(
                if package.sig_alg.len() > MAX_SIG_ALG_BYTES
                    || package.sig.len() > MAX_SIGNATURE_BYTES
                {
                    malformed()
                } else {
                    invalid()
                },
            );
        }
        let key = (package.role.code(), package.signer.to_array());
        if previous.is_some_and(|prior| prior >= key) {
            return Err(invalid());
        }
        previous = Some(key);
    }
    Ok(())
}

/// The parsed form-5 closure payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClosurePayload {
    /// Complete declared object closure, sorted by encoded ID and unique.
    pub objects: Vec<TypedId>,
    /// Exact decision tuple bytes.
    pub decision_tuple: Vec<u8>,
    /// Exact time-material bytes; an explicit empty byte string is preserved.
    pub time_material: Vec<u8>,
    /// Exact policy payload bytes.
    pub policy_payload: Vec<u8>,
}

fn read_id_list(r: &mut Reader<'_>, field: &'static str) -> Result<Vec<TypedId>, WireError> {
    let count = r.count(62, field)?;
    let mut out = Vec::with_capacity(count);
    let mut previous: Option<&[u8]> = None;
    for _ in 0..count {
        let start = r.pos();
        let id = typed_id(r.id(field)?);
        let encoded = r.slice_from(start);
        if previous.is_some_and(|prior| prior >= encoded) {
            return Err(r.bad(WireErrorKind::InvalidValue, field));
        }
        previous = Some(encoded);
        out.push(id);
    }
    Ok(out)
}

impl ClosurePayload {
    /// Decodes exactly one closure payload.
    pub fn decode(input: &[u8]) -> Result<Self, PreimageError> {
        let mut r = Reader::new(input);
        let objects = read_id_list(&mut r, "objects").map_err(lift_wire)?;
        let decision_tuple = r.b("decisionTuple").map_err(lift_wire)?.to_vec();
        let time_material = r.b("timeMaterial").map_err(lift_wire)?.to_vec();
        let policy_payload = r.b("policyPayload").map_err(lift_wire)?.to_vec();
        r.finish().map_err(lift_wire)?;
        Ok(Self {
            objects,
            decision_tuple,
            time_material,
            policy_payload,
        })
    }

    /// Canonical closure-payload bytes.
    pub fn encode(&self) -> Result<Vec<u8>, PreimageError> {
        validate_sorted_ids(&self.objects)?;
        let mut out = Vec::new();
        put_id_list(&mut out, &self.objects).map_err(lift_record)?;
        put_b(&mut out, &self.decision_tuple).map_err(lift_record)?;
        put_b(&mut out, &self.time_material).map_err(lift_record)?;
        put_b(&mut out, &self.policy_payload).map_err(lift_record)?;
        Ok(out)
    }
}

/// One decoded section-6 preimage item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreimageItem {
    /// Consuming or containing journal sequence.
    pub seq: u64,
    /// Section-6 form.
    pub form: PreimageForm,
    /// Native typed ID of `payload`.
    pub subject: TypedId,
    /// Exact payload bytes.
    pub payload: Vec<u8>,
    /// Exact envelope bytes, or the explicit empty byte string.
    pub envelope: Vec<u8>,
    /// Exact detached packages in canonical `(role, signer)` order.
    pub packages: Vec<Package>,
    /// Evidence IDs referenced by a form-1 occurrence, sorted by encoded ID.
    pub evidence: Vec<TypedId>,
}

impl PreimageItem {
    /// The item occurrence key.
    pub fn key(&self) -> OccurrenceKey {
        OccurrenceKey {
            seq: self.seq,
            form: self.form,
            subject: self.subject.clone(),
        }
    }

    /// Validates canonical in-memory form before encoding or census use.
    pub fn validate(&self) -> Result<(), PreimageError> {
        validate_typed_id(&self.subject)?;
        validate_packages(&self.packages)?;
        validate_sorted_ids(&self.evidence)?;
        match self.form {
            PreimageForm::ProjectedEntry => Ok(()),
            PreimageForm::JournalSidecar | PreimageForm::Evidence => {
                if self.envelope.is_empty() && self.evidence.is_empty() {
                    Ok(())
                } else {
                    Err(invalid())
                }
            }
            PreimageForm::NonTargetReceipt => {
                if self.envelope.is_empty()
                    && self.evidence.is_empty()
                    && self.packages.len() == 1
                    && self
                        .packages
                        .first()
                        .is_some_and(|p| p.role == Role::OriginalSubject)
                {
                    Ok(())
                } else {
                    Err(invalid())
                }
            }
            PreimageForm::PbClosure => {
                if !self.envelope.is_empty()
                    || !self.packages.is_empty()
                    || !self.evidence.is_empty()
                {
                    return Err(invalid());
                }
                ClosurePayload::decode(&self.payload).map(|_| ())
            }
        }
    }

    /// Canonical bytes of this item, without the outer section-list `B`.
    pub fn encode(&self) -> Result<Vec<u8>, PreimageError> {
        self.validate()?;
        let mut out = Vec::new();
        put_u64(&mut out, self.seq);
        put_u64(&mut out, self.form.code());
        put_id(&mut out, &self.subject).map_err(lift_record)?;
        put_b(&mut out, &self.payload).map_err(lift_record)?;
        put_b(&mut out, &self.envelope).map_err(lift_record)?;
        put_n(&mut out, self.packages.len()).map_err(lift_record)?;
        for package in &self.packages {
            put_u64(&mut out, package.role.code());
            put_b(&mut out, package.signer.as_bytes()).map_err(lift_record)?;
            put_b(&mut out, &package.sig_alg).map_err(lift_record)?;
            put_b(&mut out, &package.sig).map_err(lift_record)?;
        }
        put_n(&mut out, self.evidence.len()).map_err(lift_record)?;
        for id in &self.evidence {
            put_id(&mut out, id).map_err(lift_record)?;
        }
        Ok(out)
    }

    /// Decodes exactly one item, with no trailing bytes.
    pub fn decode(input: &[u8]) -> Result<Self, PreimageError> {
        decode_item(input, 0)
    }
}

fn typed_id((alg, digest): (Vec<u8>, Vec<u8>)) -> TypedId {
    let alg = if alg == b"sha512" {
        HashAlg::Sha512
    } else {
        HashAlg::Sha384
    };
    TypedId { alg, digest }
}

fn read_package(r: &mut Reader<'_>) -> Result<Package, WireError> {
    let role_code = r.u("package.role")?;
    let role_at = r.last_content();
    let role = Role::from_code(role_code)
        .ok_or_else(|| Reader::err_at(WireErrorKind::InvalidValue, "package.role", role_at))?;
    let signer = r.k("package.signer")?;
    let sig_alg = r.b("package.sigAlg")?;
    if sig_alg.is_empty() {
        return Err(r.bad(WireErrorKind::InvalidValue, "package.sigAlg"));
    }
    if sig_alg.len() > MAX_SIG_ALG_BYTES {
        return Err(r.bad_start(WireErrorKind::Malformed, "package.sigAlg"));
    }
    let sig_alg = sig_alg.to_vec();
    let sig = r.b("package.sig")?;
    if sig.is_empty() {
        return Err(r.bad(WireErrorKind::InvalidValue, "package.sig"));
    }
    if sig.len() > MAX_SIGNATURE_BYTES {
        return Err(r.bad_start(WireErrorKind::Malformed, "package.sig"));
    }
    Ok(Package {
        role,
        signer: Digest48::from_array(signer),
        sig_alg,
        sig: sig.to_vec(),
    })
}

fn read_packages(r: &mut Reader<'_>) -> Result<Vec<Package>, WireError> {
    // Smallest structural package: U(role) || K(signer) || B(alg) || B(sig).
    let count = r.count(68, "packages")?;
    if count > MAX_PACKAGES {
        return Err(r.bad_start(WireErrorKind::Malformed, "packages"));
    }
    let mut out = Vec::with_capacity(count);
    let mut previous: Option<(u64, [u8; 48])> = None;
    for _ in 0..count {
        let package = read_package(r)?;
        let key = (package.role.code(), package.signer.to_array());
        if previous.is_some_and(|prior| prior >= key) {
            return Err(r.bad(WireErrorKind::InvalidValue, "packages"));
        }
        previous = Some(key);
        out.push(package);
    }
    Ok(out)
}

fn decode_item(input: &[u8], base: usize) -> Result<PreimageItem, PreimageError> {
    let mut r = Reader::nested(input, base);
    let seq = r.u("seq").map_err(lift_wire)?;
    let form_code = r.u("form").map_err(lift_wire)?;
    let form = PreimageForm::from_code(form_code)
        .ok_or_else(|| lift_wire(r.bad(WireErrorKind::InvalidValue, "form")))?;
    let subject = typed_id(r.id("subject").map_err(lift_wire)?);
    let payload = r.b("payload").map_err(lift_wire)?.to_vec();
    let envelope = r.b("envelope").map_err(lift_wire)?.to_vec();
    let packages = read_packages(&mut r).map_err(lift_wire)?;
    let evidence = read_id_list(&mut r, "evidence").map_err(lift_wire)?;
    r.finish().map_err(lift_wire)?;
    let item = PreimageItem {
        seq,
        form,
        subject,
        payload,
        envelope,
        packages,
        evidence,
    };
    item.validate()?;
    Ok(item)
}

fn item_sort_key(item: &PreimageItem) -> Result<(u64, u64, Vec<u8>), PreimageError> {
    Ok((item.seq, item.form.code(), encoded_typed_id(&item.subject)?))
}

fn validate_section6_items(items: &[PreimageItem]) -> Result<(), PreimageError> {
    if items.len() > MAX_LIST_ITEMS {
        return Err(malformed());
    }
    let mut previous: Option<(u64, u64, Vec<u8>)> = None;
    for item in items {
        item.validate()?;
        let key = item_sort_key(item)?;
        if previous.as_ref().is_some_and(|prior| *prior >= key) {
            return Err(invalid());
        }
        previous = Some(key);
    }
    Ok(())
}

/// Encodes a section-6 body (`L(B(item))`) in canonical order.
pub fn encode_section6_body(items: &[PreimageItem]) -> Result<Vec<u8>, PreimageError> {
    validate_section6_items(items)?;
    let mut out = Vec::new();
    put_n(&mut out, items.len()).map_err(lift_record)?;
    for item in items {
        put_b(&mut out, &item.encode()?).map_err(lift_record)?;
    }
    Ok(out)
}

/// Decodes a section-6 body and enforces its canonical occurrence order.
pub fn decode_section6_body(input: &[u8]) -> Result<Vec<PreimageItem>, PreimageError> {
    let mut r = Reader::new(input);
    let count = r.count(4, "items").map_err(lift_wire)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = r.b("item").map_err(lift_wire)?;
        let base = r.last_content();
        out.push(decode_item(bytes, base)?);
    }
    r.finish().map_err(lift_wire)?;
    validate_section6_items(&out)?;
    Ok(out)
}

fn validate_marker(item: &CapsuleItem) -> Result<(), PreimageError> {
    let CapsuleVariant::Marker {
        marker,
        sig_alg,
        sig,
        original_jseq,
        auth_jseq,
        last_status_jseq,
    } = &item.variant
    else {
        return Ok(());
    };
    if sig_alg.is_empty() || sig.is_empty() {
        return Err(invalid());
    }
    if sig_alg.len() > MAX_SIG_ALG_BYTES || sig.len() > MAX_SIGNATURE_BYTES {
        return Err(malformed());
    }
    let decoded = Redacted::decode(marker).map_err(lift_record)?;
    if decoded.original != item.original || decoded.original_jseq != *original_jseq {
        return Err(PreimageError::new(PreimageErrorKind::ScopeMismatch, 0));
    }
    if auth_jseq > last_status_jseq {
        return Err(invalid());
    }
    Ok(())
}

fn validate_section12_items(items: &[CapsuleItem]) -> Result<(), PreimageError> {
    if items.len() > MAX_LIST_ITEMS {
        return Err(malformed());
    }
    let mut previous: Option<Vec<u8>> = None;
    for item in items {
        validate_typed_id(&item.original)?;
        match &item.variant {
            CapsuleVariant::CasBytes(bytes) if bytes.is_empty() => return Err(invalid()),
            CapsuleVariant::CasBytes(_) => {}
            CapsuleVariant::Marker { .. } => validate_marker(item)?,
        }
        let encoded = encoded_typed_id(&item.original)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(invalid());
        }
        previous = Some(encoded);
    }
    Ok(())
}

/// Encodes a section-12 body (`L(B(item))`) in canonical object-ID order.
pub fn encode_section12_body(items: &[CapsuleItem]) -> Result<Vec<u8>, PreimageError> {
    validate_section12_items(items)?;
    let mut out = Vec::new();
    put_n(&mut out, items.len()).map_err(lift_record)?;
    for item in items {
        put_b(&mut out, &item.encode().map_err(lift_record)?).map_err(lift_record)?;
    }
    Ok(out)
}

/// Decodes a section-12 body and enforces canonical object-ID order.
pub fn decode_section12_body(input: &[u8]) -> Result<Vec<CapsuleItem>, PreimageError> {
    let mut r = Reader::new(input);
    let count = r.count(4, "items").map_err(lift_wire)?;
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        let bytes = r.b("item").map_err(lift_wire)?;
        let base = r.last_content();
        let item = CapsuleItem::decode(bytes).map_err(|e| lift_record_at(e, base))?;
        out.push(item);
    }
    r.finish().map_err(lift_wire)?;
    validate_section12_items(&out)?;
    Ok(out)
}

/// The decoded proof-preimage dictionary: section 6 plus section 12.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProofPreimageDictionary {
    /// Canonically ordered section-6 preimage items.
    pub preimages: Vec<PreimageItem>,
    /// Canonically ordered section-12 raw/redacted object items.
    pub objects: Vec<CapsuleItem>,
}

/// Decodes the two section bodies as one dictionary.
pub fn decode_dictionary(
    section6_body: &[u8],
    section12_body: &[u8],
) -> Result<ProofPreimageDictionary, PreimageError> {
    Ok(ProofPreimageDictionary {
        preimages: decode_section6_body(section6_body)?,
        objects: decode_section12_body(section12_body)?,
    })
}

/// Hash implementation boundary used by the verifier.
///
/// Implementations return the native digest for `alg`, or `None` when that
/// algorithm is not enabled. A wrong-width return is treated as unavailable:
/// adapter failure must never become proof validation.
pub trait NativeHasher {
    /// Hashes `bytes` under `alg` when that algorithm is enabled.
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>>;
}

impl<F> NativeHasher for F
where
    F: Fn(HashAlg, &[u8]) -> Option<Vec<u8>>,
{
    fn hash(&self, alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        self(alg, bytes)
    }
}

fn check_payload_hash(
    hasher: &dyn NativeHasher,
    id: &TypedId,
    payload: &[u8],
) -> Result<(), PreimageError> {
    let Some(digest) = hasher.hash(id.alg, payload) else {
        return Err(PreimageError::new(PreimageErrorKind::NotEnabled, 0));
    };
    if digest.len() != id.alg.width() {
        return Err(PreimageError::new(PreimageErrorKind::NotEnabled, 0));
    }
    if digest == id.digest {
        Ok(())
    } else {
        Err(PreimageError::new(PreimageErrorKind::ScopeMismatch, 0))
    }
}

pub(crate) fn capsule_typed_id(id: &CapsuleId) -> Result<TypedId, PreimageError> {
    let alg = match id.0.as_slice() {
        b"sha384" => HashAlg::Sha384,
        b"sha512" => HashAlg::Sha512,
        _ => return Err(invalid()),
    };
    let typed = TypedId {
        alg,
        digest: id.1.clone(),
    };
    validate_typed_id(&typed)?;
    Ok(typed)
}

fn capsule_id_set(ids: &[CapsuleId]) -> Result<BTreeSet<TypedId>, PreimageError> {
    let mut out = BTreeSet::new();
    let mut previous: Option<Vec<u8>> = None;
    for id in ids {
        let typed = capsule_typed_id(id)?;
        let encoded = encoded_typed_id(&typed)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(invalid());
        }
        previous = Some(encoded);
        if !out.insert(typed) {
            return Err(invalid());
        }
    }
    Ok(out)
}

pub(crate) fn validate_manifest_ids(manifest: &Manifest) -> Result<(), PreimageError> {
    let mut alg: Option<HashAlg> = None;
    let mut all = Vec::new();
    all.push(&manifest.subject);
    all.push(&manifest.result);
    all.extend(manifest.objects.iter());
    all.extend(manifest.statements.iter());
    for id in all {
        let typed = capsule_typed_id(id)?;
        if let Some(first) = alg {
            if first != typed.alg {
                return Err(invalid());
            }
        } else {
            alg = Some(typed.alg);
        }
    }
    Ok(())
}

fn validate_census_forms(census: &DependencyCensus) -> Result<(), PreimageError> {
    let sets = [
        (&census.projected_entries, PreimageForm::ProjectedEntry),
        (&census.journal_sidecars, PreimageForm::JournalSidecar),
        (&census.evidence, PreimageForm::Evidence),
        (&census.non_target_receipts, PreimageForm::NonTargetReceipt),
        (&census.closures, PreimageForm::PbClosure),
    ];
    for (set, form) in sets {
        for key in set {
            if key.form != form {
                return Err(PreimageError::with_ref(
                    PreimageErrorKind::RegistryIncomplete,
                    InputRef::Preimage(key.clone()),
                ));
            }
        }
    }
    Ok(())
}

fn exact_form_census(
    actual: &BTreeMap<OccurrenceKey, &PreimageItem>,
    required: &BTreeSet<OccurrenceKey>,
    form: PreimageForm,
) -> Result<(), PreimageError> {
    for key in required {
        if !actual.contains_key(key) {
            return Err(PreimageError::with_ref(
                PreimageErrorKind::Incomplete,
                InputRef::Preimage(key.clone()),
            ));
        }
    }
    for key in actual.keys().filter(|key| key.form == form) {
        if !required.contains(key) {
            return Err(PreimageError::with_ref(
                PreimageErrorKind::UnusedInput,
                InputRef::Preimage(key.clone()),
            ));
        }
    }
    Ok(())
}

/// Verifies hashes and exact dependency coverage of a decoded dictionary.
///
/// The function is pure and performs no allocation proportional to anything
/// other than the already decoded in-memory inputs. Missing form occurrences
/// and missing section-12 bytes are `Incomplete`; dependencies absent from the
/// manifest registry are `RegistryIncomplete`; unreferenced section-6 items,
/// manifest entries and section-12 items are `UnusedInput`.
pub fn verify_dictionary(
    dictionary: &ProofPreimageDictionary,
    manifest: &Manifest,
    census: &DependencyCensus,
    hasher: &dyn NativeHasher,
) -> Result<(), PreimageError> {
    validate_section6_items(&dictionary.preimages)?;
    validate_section12_items(&dictionary.objects)?;
    validate_manifest_ids(manifest)?;
    validate_census_forms(census)?;

    for item in &dictionary.preimages {
        check_payload_hash(hasher, &item.subject, &item.payload)?;
    }
    for item in &dictionary.objects {
        if let CapsuleVariant::CasBytes(bytes) = &item.variant {
            check_payload_hash(hasher, &item.original, bytes)?;
        }
    }

    let mut actual: BTreeMap<OccurrenceKey, &PreimageItem> = BTreeMap::new();
    for item in &dictionary.preimages {
        actual.insert(item.key(), item);
    }

    exact_form_census(
        &actual,
        &census.projected_entries,
        PreimageForm::ProjectedEntry,
    )?;
    exact_form_census(
        &actual,
        &census.journal_sidecars,
        PreimageForm::JournalSidecar,
    )?;
    exact_form_census(
        &actual,
        &census.non_target_receipts,
        PreimageForm::NonTargetReceipt,
    )?;
    exact_form_census(&actual, &census.closures, PreimageForm::PbClosure)?;

    let mut required_evidence = census.evidence.clone();
    for key in &census.projected_entries {
        if let Some(item) = actual.get(key) {
            for evidence in &item.evidence {
                required_evidence.insert(OccurrenceKey {
                    seq: key.seq,
                    form: PreimageForm::Evidence,
                    subject: evidence.clone(),
                });
            }
        }
    }
    exact_form_census(&actual, &required_evidence, PreimageForm::Evidence)?;

    let mut required_objects = census.objects.clone();
    for key in &census.closures {
        if let Some(item) = actual.get(key) {
            let closure = ClosurePayload::decode(&item.payload)?;
            for object in closure.objects {
                required_objects.insert(object);
            }
        }
    }

    let manifest_objects = capsule_id_set(&manifest.objects)?;
    if let Some(id) = required_objects.difference(&manifest_objects).next() {
        return Err(PreimageError::with_ref(
            PreimageErrorKind::RegistryIncomplete,
            InputRef::Object(id.clone()),
        ));
    }
    if let Some(id) = manifest_objects.difference(&required_objects).next() {
        return Err(PreimageError::with_ref(
            PreimageErrorKind::UnusedInput,
            InputRef::Object(id.clone()),
        ));
    }

    let mut actual_objects = BTreeSet::new();
    for item in &dictionary.objects {
        actual_objects.insert(item.original.clone());
    }
    if let Some(id) = manifest_objects.difference(&actual_objects).next() {
        return Err(PreimageError::with_ref(
            PreimageErrorKind::Incomplete,
            InputRef::Object(id.clone()),
        ));
    }
    if let Some(id) = actual_objects.difference(&manifest_objects).next() {
        return Err(PreimageError::with_ref(
            PreimageErrorKind::UnusedInput,
            InputRef::Object(id.clone()),
        ));
    }

    let manifest_statements = capsule_id_set(&manifest.statements)?;
    if let Some(id) = census.statements.difference(&manifest_statements).next() {
        return Err(PreimageError::with_ref(
            PreimageErrorKind::RegistryIncomplete,
            InputRef::Statement(id.clone()),
        ));
    }
    if let Some(id) = manifest_statements.difference(&census.statements).next() {
        return Err(PreimageError::with_ref(
            PreimageErrorKind::UnusedInput,
            InputRef::Statement(id.clone()),
        ));
    }
    Ok(())
}

fn decode_capsule_section6(
    section: Option<&pqvcs_wire::capsule::Section<'_>>,
) -> Result<Vec<PreimageItem>, PreimageError> {
    let section = section.ok_or_else(|| {
        PreimageError::with_ref(PreimageErrorKind::Incomplete, InputRef::Section(6))
    })?;
    let mut out = Vec::with_capacity(section.items.len());
    for item in &section.items {
        out.push(PreimageItem::decode(item)?);
    }
    validate_section6_items(&out)?;
    Ok(out)
}

pub(crate) fn decode_capsule_section12(
    section: Option<&pqvcs_wire::capsule::Section<'_>>,
) -> Result<Vec<CapsuleItem>, PreimageError> {
    let section = section.ok_or_else(|| {
        PreimageError::with_ref(PreimageErrorKind::Incomplete, InputRef::Section(12))
    })?;
    let mut out = Vec::with_capacity(section.items.len());
    for item in &section.items {
        out.push(CapsuleItem::decode(item).map_err(lift_record)?);
    }
    validate_section12_items(&out)?;
    Ok(out)
}

/// Borrows raw section-12 payloads while retaining decoded marker fields.
pub(crate) fn decode_capsule_section12_borrowed<'a>(
    section: Option<&'a pqvcs_wire::capsule::Section<'a>>,
) -> Result<Vec<CapsuleItemRef<'a>>, PreimageError> {
    let section = section.ok_or_else(|| {
        PreimageError::with_ref(PreimageErrorKind::Incomplete, InputRef::Section(12))
    })?;
    if section.items.len() > MAX_LIST_ITEMS {
        return Err(malformed());
    }
    let mut out = Vec::with_capacity(section.items.len());
    let mut previous: Option<Vec<u8>> = None;
    for bytes in &section.items {
        let item = CapsuleItemRef::decode(bytes).map_err(lift_record)?;
        validate_typed_id(&item.original)?;
        if let pqvcs_server_ops::redacted::CapsuleVariantRef::Marker(marker) = &item.variant {
            let owned = CapsuleItem {
                original: item.original.clone(),
                variant: marker.clone(),
            };
            validate_marker(&owned)?;
        }
        let encoded = encoded_typed_id(&item.original)?;
        if previous.as_ref().is_some_and(|prior| *prior >= encoded) {
            return Err(invalid());
        }
        previous = Some(encoded);
        out.push(item);
    }
    Ok(out)
}

/// Decodes sections 6 and 12 of a capsule and verifies their dependency census.
pub fn verify_capsule(
    capsule: &Capsule<'_>,
    census: &DependencyCensus,
    hasher: &dyn NativeHasher,
) -> Result<ProofPreimageDictionary, PreimageError> {
    let dictionary = ProofPreimageDictionary {
        preimages: decode_capsule_section6(capsule.section(6))?,
        objects: decode_capsule_section12(capsule.section(12))?,
    };
    verify_dictionary(&dictionary, &capsule.manifest, census, hasher)?;
    Ok(dictionary)
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-13/AT-C18: proof preimage dictionary
    // positive vectors, single-field negatives, empty-vs-unset encoding and census.
    use super::*;
    use pqvcs_wire::capsule::{Manifest, Section, SubjectKind};
    use pqvcs_wire_test_support::rec_codec as e;

    fn fake_hash(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        let width = alg.width();
        let mut out = vec![0u8; width];
        for (index, byte) in bytes.iter().enumerate() {
            let slot = index % width;
            out[slot] = out[slot].wrapping_add(*byte ^ (index as u8));
        }
        if let Some(first) = out.first_mut() {
            *first ^= bytes.len() as u8;
        }
        Some(out)
    }

    fn hasher(alg: HashAlg, bytes: &[u8]) -> Option<Vec<u8>> {
        fake_hash(alg, bytes)
    }

    fn tid(payload: &[u8]) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: fake_hash(HashAlg::Sha384, payload).unwrap(),
        }
    }

    fn cid(id: &TypedId) -> CapsuleId {
        (id.alg.name().to_vec(), id.digest.clone())
    }

    fn enc_id(id: &TypedId) -> Vec<u8> {
        [e::b(id.alg.name()), e::b(&id.digest)].concat()
    }

    fn package(role: Role, fill: u8) -> Package {
        Package {
            role,
            signer: Digest48::from_array([fill; 48]),
            sig_alg: b"ML-DSA-87".to_vec(),
            sig: vec![fill, 0x5a],
        }
    }

    fn package_wire(package: &Package) -> Vec<u8> {
        [
            e::u(package.role.code()),
            e::b(package.signer.as_bytes()),
            e::b(&package.sig_alg),
            e::b(&package.sig),
        ]
        .concat()
    }

    fn packages_wire(packages: &[Package]) -> Vec<u8> {
        let mut out = (packages.len() as u32).to_be_bytes().to_vec();
        for package in packages {
            out.extend(package_wire(package));
        }
        out
    }

    fn item_wire(
        seq: u64,
        form: u64,
        subject: &TypedId,
        payload: &[u8],
        envelope: &[u8],
        packages: &[Package],
        evidence: &[TypedId],
    ) -> Vec<u8> {
        let evidence_wire: Vec<Vec<u8>> = evidence.iter().map(enc_id).collect();
        [
            e::u(seq),
            e::u(form),
            enc_id(subject),
            e::b(payload),
            e::b(envelope),
            packages_wire(packages),
            e::list(&evidence_wire),
        ]
        .concat()
    }

    struct Fixture {
        items: Vec<PreimageItem>,
        objects: Vec<CapsuleItem>,
        manifest: Manifest,
        census: DependencyCensus,
    }

    fn fixture() -> Fixture {
        let evidence_payload = b"evidence-preimage".to_vec();
        let evidence_subject = tid(&evidence_payload);
        let object_bytes = b"canonical-cas-object".to_vec();
        let object_id = tid(&object_bytes);
        let closure = ClosurePayload {
            objects: vec![object_id.clone()],
            decision_tuple: b"decision".to_vec(),
            time_material: Vec::new(),
            policy_payload: b"policy".to_vec(),
        };
        let closure_payload = closure.encode().unwrap();
        let closure_subject = tid(&closure_payload);

        let projected_payload = b"projected-subject".to_vec();
        let projected_subject = tid(&projected_payload);
        let projected = PreimageItem {
            seq: 7,
            form: PreimageForm::ProjectedEntry,
            subject: projected_subject,
            payload: projected_payload,
            envelope: b"exact-envelope".to_vec(),
            packages: vec![package(Role::OriginalSubject, 1)],
            evidence: vec![evidence_subject.clone()],
        };
        let evidence = PreimageItem {
            seq: 7,
            form: PreimageForm::Evidence,
            subject: evidence_subject,
            payload: evidence_payload,
            envelope: Vec::new(),
            packages: Vec::new(),
            evidence: Vec::new(),
        };
        let closure_item = PreimageItem {
            seq: 7,
            form: PreimageForm::PbClosure,
            subject: closure_subject,
            payload: closure_payload,
            envelope: Vec::new(),
            packages: Vec::new(),
            evidence: Vec::new(),
        };
        let sidecar_payload = b"journal-sidecar".to_vec();
        let sidecar = PreimageItem {
            seq: 8,
            form: PreimageForm::JournalSidecar,
            subject: tid(&sidecar_payload),
            payload: sidecar_payload,
            envelope: Vec::new(),
            packages: vec![package(Role::Proposer, 2)],
            evidence: Vec::new(),
        };
        let receipt_payload = b"non-target-receipt".to_vec();
        let receipt = PreimageItem {
            seq: 9,
            form: PreimageForm::NonTargetReceipt,
            subject: tid(&receipt_payload),
            payload: receipt_payload,
            envelope: Vec::new(),
            packages: vec![package(Role::OriginalSubject, 4)],
            evidence: Vec::new(),
        };
        let items = vec![projected, evidence, closure_item, sidecar, receipt];
        let objects = vec![CapsuleItem {
            original: object_id,
            variant: CapsuleVariant::CasBytes(object_bytes),
        }];
        let statement = TypedId::sha384_filled(0x51);
        let manifest = Manifest {
            subject_kind: SubjectKind::Artifact,
            domain: [0xd0; 16],
            repo: [0xa0; 16],
            subject: cid(&TypedId::sha384_filled(0x10)),
            result: cid(&TypedId::sha384_filled(0x11)),
            seq: 41,
            index: 6,
            objects: objects.iter().map(|item| cid(&item.original)).collect(),
            statements: vec![cid(&statement)],
        };
        let mut census = DependencyCensus::default();
        for item in &items {
            match item.form {
                PreimageForm::ProjectedEntry => {
                    census.projected_entries.insert(item.key());
                }
                PreimageForm::JournalSidecar => {
                    census.journal_sidecars.insert(item.key());
                }
                PreimageForm::NonTargetReceipt => {
                    census.non_target_receipts.insert(item.key());
                }
                PreimageForm::PbClosure => {
                    census.closures.insert(item.key());
                }
                PreimageForm::Evidence => {}
            }
        }
        census.statements.insert(statement);
        Fixture {
            items,
            objects,
            manifest,
            census,
        }
    }

    fn dictionary(f: &Fixture) -> ProofPreimageDictionary {
        ProofPreimageDictionary {
            preimages: f.items.clone(),
            objects: f.objects.clone(),
        }
    }

    fn verify_err(
        dictionary: &ProofPreimageDictionary,
        manifest: &Manifest,
        census: &DependencyCensus,
    ) -> PreimageError {
        verify_dictionary(dictionary, manifest, census, &hasher).expect_err("must refuse")
    }

    #[test]
    fn positive_vectors_roundtrip_and_verify_complete_census() {
        let f = fixture();
        let body6 = encode_section6_body(&f.items).unwrap();
        let decoded6 = decode_section6_body(&body6).unwrap();
        assert_eq!(decoded6, f.items);
        assert_eq!(encode_section6_body(&decoded6).unwrap(), body6);

        let body12 = encode_section12_body(&f.objects).unwrap();
        let decoded12 = decode_section12_body(&body12).unwrap();
        assert_eq!(decoded12, f.objects);
        assert_eq!(encode_section12_body(&decoded12).unwrap(), body12);

        let decoded = decode_dictionary(&body6, &body12).unwrap();
        verify_dictionary(&decoded, &f.manifest, &f.census, &hasher).unwrap();
    }

    #[test]
    fn positive_capsule_sections_decode_and_verify() {
        let f = fixture();
        let raw6: Vec<Vec<u8>> = f.items.iter().map(|item| item.encode().unwrap()).collect();
        let raw12: Vec<Vec<u8>> = f
            .objects
            .iter()
            .map(|item| item.encode().unwrap())
            .collect();
        let refs6: Vec<&[u8]> = raw6.iter().map(Vec::as_slice).collect();
        let refs12: Vec<&[u8]> = raw12.iter().map(Vec::as_slice).collect();
        let sections: Vec<Section<'_>> = (1..=12u64)
            .map(|kind| Section {
                kind,
                items: match kind {
                    6 => refs6.clone(),
                    12 => refs12.clone(),
                    _ => Vec::new(),
                },
            })
            .collect();
        let capsule = Capsule {
            manifest_bytes: b"",
            manifest: f.manifest.clone(),
            manifest_hash: [0x77; 48],
            manifest_hash_at: 0,
            sections,
        };
        let verified = verify_capsule(&capsule, &f.census, &hasher).unwrap();
        assert_eq!(verified.preimages, f.items);
        assert_eq!(verified.objects, f.objects);
    }

    #[test]
    fn single_field_mutations_are_refused() {
        let payload = b"subject";
        let subject = tid(payload);
        let good = item_wire(
            7,
            2,
            &subject,
            payload,
            b"",
            &[package(Role::Proposer, 2)],
            &[],
        );

        let mut bad_form = good.clone();
        bad_form[15] = 9;
        assert_eq!(
            PreimageItem::decode(&bad_form).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );

        let mut trailing = good.clone();
        trailing.push(0);
        assert_eq!(
            PreimageItem::decode(&trailing).unwrap_err().kind,
            PreimageErrorKind::TrailingBytes
        );

        let nonempty_envelope = item_wire(7, 2, &subject, payload, b"x", &[], &[]);
        assert_eq!(
            PreimageItem::decode(&nonempty_envelope).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );

        let evidence_in_form3 = item_wire(
            7,
            3,
            &subject,
            payload,
            b"",
            &[],
            &[TypedId::sha384_filled(1)],
        );
        assert_eq!(
            PreimageItem::decode(&evidence_in_form3).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );

        let wrong_receipt_role = item_wire(
            7,
            4,
            &subject,
            payload,
            b"",
            &[package(Role::Proposer, 2)],
            &[],
        );
        assert_eq!(
            PreimageItem::decode(&wrong_receipt_role).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );

        let unsorted_evidence = item_wire(
            7,
            1,
            &subject,
            payload,
            b"env",
            &[],
            &[TypedId::sha384_filled(2), TypedId::sha384_filled(1)],
        );
        assert_eq!(
            PreimageItem::decode(&unsorted_evidence).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );

        let unsorted_packages = item_wire(
            7,
            1,
            &subject,
            payload,
            b"env",
            &[
                package(Role::Proposer, 2),
                package(Role::OriginalSubject, 1),
            ],
            &[],
        );
        assert_eq!(
            PreimageItem::decode(&unsorted_packages).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );
    }

    #[test]
    fn explicit_empty_fields_are_not_unset_or_omitted_bytes() {
        let payload = b"x";
        let subject = tid(payload);
        let bytes = item_wire(1, 2, &subject, payload, b"", &[], &[]);
        let decoded = PreimageItem::decode(&bytes).unwrap();
        assert!(decoded.envelope.is_empty());
        assert!(decoded.packages.is_empty());
        assert!(decoded.evidence.is_empty());

        // Offset 83 is the four-byte explicit empty envelope length in this vector.
        assert_eq!(&bytes[83..87], &[0, 0, 0, 0]);
        let mut omitted = bytes.clone();
        omitted.drain(83..87);
        assert!(PreimageItem::decode(&omitted).is_err());
        assert_ne!(omitted.len(), bytes.len());

        let closure = ClosurePayload {
            objects: Vec::new(),
            decision_tuple: b"decision".to_vec(),
            time_material: Vec::new(),
            policy_payload: Vec::new(),
        };
        let closure_bytes = closure.encode().unwrap();
        let closure_subject = tid(&closure_bytes);
        let form5 = item_wire(2, 5, &closure_subject, &closure_bytes, b"", &[], &[]);
        let decoded = PreimageItem::decode(&form5).unwrap();
        let closure = ClosurePayload::decode(&decoded.payload).unwrap();
        assert!(closure.time_material.is_empty());
        assert!(closure.policy_payload.is_empty());
    }

    #[test]
    fn missing_dependencies_are_incomplete_or_registry_incomplete() {
        let f = fixture();

        let without_object_bytes = ProofPreimageDictionary {
            preimages: f.items.clone(),
            objects: Vec::new(),
        };
        let err = verify_err(&without_object_bytes, &f.manifest, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::Incomplete);
        assert!(matches!(err.reference, Some(InputRef::Object(_))));

        let without_evidence = ProofPreimageDictionary {
            preimages: f
                .items
                .iter()
                .filter(|item| item.form != PreimageForm::Evidence)
                .cloned()
                .collect(),
            objects: f.objects.clone(),
        };
        let err = verify_err(&without_evidence, &f.manifest, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::Incomplete);
        assert!(matches!(err.reference, Some(InputRef::Preimage(_))));

        let mut missing_registry = f.manifest.clone();
        missing_registry.objects.clear();
        let err = verify_err(&dictionary(&f), &missing_registry, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::RegistryIncomplete);
        assert!(matches!(err.reference, Some(InputRef::Object(_))));
    }

    #[test]
    fn orphan_objects_preimages_and_manifest_entries_are_unused_input() {
        let f = fixture();

        let orphan_bytes = b"orphan-object".to_vec();
        let orphan = CapsuleItem {
            original: tid(&orphan_bytes),
            variant: CapsuleVariant::CasBytes(orphan_bytes),
        };
        let mut objects = f.objects.clone();
        objects.push(orphan);
        objects.sort_by_key(|item| encoded_typed_id(&item.original).unwrap());
        let with_orphan_object = ProofPreimageDictionary {
            preimages: f.items.clone(),
            objects,
        };
        let err = verify_err(&with_orphan_object, &f.manifest, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::UnusedInput);
        assert!(matches!(err.reference, Some(InputRef::Object(_))));

        let orphan_payload = b"orphan-evidence".to_vec();
        let orphan_preimage = PreimageItem {
            seq: 7,
            form: PreimageForm::Evidence,
            subject: tid(&orphan_payload),
            payload: orphan_payload,
            envelope: Vec::new(),
            packages: Vec::new(),
            evidence: Vec::new(),
        };
        let mut preimages = f.items.clone();
        preimages.push(orphan_preimage);
        preimages.sort_by_key(|item| item_sort_key(item).unwrap());
        let with_orphan_preimage = ProofPreimageDictionary {
            preimages,
            objects: f.objects.clone(),
        };
        let err = verify_err(&with_orphan_preimage, &f.manifest, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::UnusedInput);
        assert!(matches!(err.reference, Some(InputRef::Preimage(_))));

        let mut extra_manifest = f.manifest.clone();
        extra_manifest
            .objects
            .push(cid(&TypedId::sha384_filled(0x7f)));
        let err = verify_err(&dictionary(&f), &extra_manifest, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::UnusedInput);
    }

    #[test]
    fn raw_hash_mismatch_is_scope_mismatch() {
        let f = fixture();
        let wrong = CapsuleItem {
            original: TypedId::sha384_filled(0x99),
            variant: CapsuleVariant::CasBytes(b"different bytes".to_vec()),
        };
        let bad = ProofPreimageDictionary {
            preimages: f.items.clone(),
            objects: vec![wrong],
        };
        let err = verify_err(&bad, &f.manifest, &f.census);
        assert_eq!(err.kind, PreimageErrorKind::ScopeMismatch);
    }

    #[test]
    fn redacted_marker_section12_item_roundtrips() {
        let original = TypedId::sha384_filled(0x44);
        let marker_payload = [
            pqvcs_server_ops::redacted::TAG.to_vec(),
            e::sh_strict(),
            e::ctx(3),
            enc_id(&original),
            e::u(42),
            enc_id(&TypedId::sha384_filled(7)),
            enc_id(&TypedId::sha384_filled(8)),
            e::u(9),
            e::u(1),
            e::u(0),
            e::b(b"eu-west-1"),
        ]
        .concat();
        let item = CapsuleItem {
            original,
            variant: CapsuleVariant::Marker {
                marker: marker_payload,
                sig_alg: b"ML-DSA-87".to_vec(),
                sig: b"sig".to_vec(),
                original_jseq: 42,
                auth_jseq: 43,
                last_status_jseq: 44,
            },
        };
        let body = encode_section12_body(std::slice::from_ref(&item)).unwrap();
        assert_eq!(decode_section12_body(&body).unwrap(), vec![item]);
    }

    #[test]
    fn duplicate_preimage_keys_are_invalid() {
        let f = fixture();
        let mut items = f.items.clone();
        items.push(items[0].clone());
        assert_eq!(
            encode_section6_body(&items).unwrap_err().kind,
            PreimageErrorKind::InvalidValue
        );
    }
}
