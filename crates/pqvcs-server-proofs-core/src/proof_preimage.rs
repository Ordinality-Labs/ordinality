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
use pqvcs_server_ops_core::redacted::{CapsuleItem, CapsuleItemRef, CapsuleVariant, Redacted};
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

#[doc(hidden)]
pub fn item_sort_key(item: &PreimageItem) -> Result<(u64, u64, Vec<u8>), PreimageError> {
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

#[doc(hidden)]
pub fn capsule_typed_id(id: &CapsuleId) -> Result<TypedId, PreimageError> {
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

#[doc(hidden)]
pub fn validate_manifest_ids(manifest: &Manifest) -> Result<(), PreimageError> {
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
#[doc(hidden)]
pub fn decode_capsule_section12_borrowed<'a>(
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
        if let pqvcs_server_ops_core::redacted::CapsuleVariantRef::Marker(marker) = &item.variant {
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
