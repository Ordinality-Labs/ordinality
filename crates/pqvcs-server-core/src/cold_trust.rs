//! Cold trust and capsule section-7 certificate verification.
//!
//! Section 7 is the trust chain of an offline proof.  In cold verification the
//! single kind-0 bootstrap package is checked against the independently
//! installed external pin before any log key is used.  Kind-1 items then bind
//! every relied-on certificate package to the exact type-7 authority event (or
//! to genesis at activation sequence zero), and kind-2 items bind every relied-
//! on root transition to the exact type-11 event.  Event authorization and
//! witness evidence are supplied by the proof composer from the committed
//! sections; this module consumes them without performing I/O.
//!
//! Item order is canonical rather than execution order: kind, then certificate
//! payload ID for kind 1, then transition sequence for kind 2.  The verifier
//! checks that order exactly, rejects duplicate or unused committed evidence,
//! and applies lifecycle/root-transition events in ascending journal sequence.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use crate::authority_event::{self, Body, EventType};
use crate::bootstrap_validator::{
    self, BootstrapError, BootstrapSignatureVerifier, FirstBinding, ValidatedBootstrap,
};
use crate::cas::ObjectHasher;
use crate::certificate_lifecycle::{
    CertificateLifecycle, CompositeCertificateVerifier, LifecycleError, LifecycleEvidence, RootPin,
    RootQLedger,
};
use crate::config::ProfileSet;
use crate::external_pin::PinFile;
use crate::logkeycert_v2;
use crate::proof_preimage::NativeHasher;
use crate::rec_codec::HashAlg;
use crate::repo_binding::RepoBinding;
use crate::root_activation_replay::{
    self, RootActivationError, RootActivationEvidence, RootActivationState,
};
use crate::root_transition::{AuthDigest, RootSigCheck, Section7Kind2};
use crate::wire::{Reader, WireError, WireErrorKind};

/// Section-7 kind carrying the cold bootstrap package.
pub const KIND_COLD_BOOTSTRAP: u64 = 0;
/// Section-7 kind carrying one certificate activation reference.
pub const KIND_CERTIFICATE: u64 = 1;
/// Section-7 kind carrying one root-transition reference.
pub const KIND_ROOT_TRANSITION: u64 = 2;

fn malformed(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::Malformed, field)
}

/// A kind-1 certificate item decoded from section 7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificateTrustItem {
    /// Complete detached certificate package bytes.
    pub cert_package: Vec<u8>,
    /// Type-7 activation sequence; zero means activation at bootstrap.
    pub activation_seq: u64,
    /// Native-hash digest of the activation event header, or of genesis at zero.
    pub lifecycle_header_hash: Vec<u8>,
}

/// One strictly decoded section-7 item.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrustItem {
    /// Kind 0: complete genesis bootstrap package bytes.
    ColdBootstrap(Vec<u8>),
    /// Kind 1: certificate package and its activation-header binding.
    Certificate(CertificateTrustItem),
    /// Kind 2: compact root-transition reference.
    RootTransition(Section7Kind2),
}

impl TrustItem {
    /// Item kind on the wire.
    pub const fn kind(&self) -> u64 {
        match self {
            Self::ColdBootstrap(_) => KIND_COLD_BOOTSTRAP,
            Self::Certificate(_) => KIND_CERTIFICATE,
            Self::RootTransition(_) => KIND_ROOT_TRANSITION,
        }
    }
}

fn decode_certificate_body(
    body: &[u8],
    base: usize,
    enabled: &ProfileSet,
) -> Result<CertificateTrustItem, WireError> {
    let mut r = Reader::nested(body, base);
    let package = r.b("certPackage")?;
    if package.is_empty() {
        return Err(malformed(&r, "certPackage"));
    }
    logkeycert_v2::decode_package(package, enabled)?;
    let activation_seq = r.u("activationSeq")?;
    let hash = r.b("lifecycleHeaderHash")?;
    if !matches!(hash.len(), 48 | 64) {
        return Err(malformed(&r, "lifecycleHeaderHash"));
    }
    r.finish()?;
    Ok(CertificateTrustItem {
        cert_package: package.to_vec(),
        activation_seq,
        lifecycle_header_hash: hash.to_vec(),
    })
}

/// Strictly decodes one section-7 item as `U(kind) || B(body)`.
///
/// Offsets are relative to the start of the item.  Unknown kinds, trailing
/// bytes and malformed certificate packages use the wire refusal position of
/// the decisive field.
pub fn decode_item(bytes: &[u8], enabled: &ProfileSet) -> Result<TrustItem, WireError> {
    let mut r = Reader::new(bytes);
    let kind = r.u("kind")?;
    if kind > KIND_ROOT_TRANSITION {
        return Err(Reader::err_at(WireErrorKind::InvalidValue, "kind", 7));
    }
    let body = r.b("body")?;
    let body_base = r.last_content();
    let item = match kind {
        KIND_COLD_BOOTSTRAP => {
            if body.is_empty() {
                return Err(malformed(&r, "body"));
            }
            TrustItem::ColdBootstrap(body.to_vec())
        }
        KIND_CERTIFICATE => {
            TrustItem::Certificate(decode_certificate_body(body, body_base, enabled)?)
        }
        KIND_ROOT_TRANSITION => {
            // Re-decode the complete item with the strict kind-2 codec so its exact
            // item-relative positions are preserved.
            TrustItem::RootTransition(Section7Kind2::decode_item(bytes)?)
        }
        _ => return Err(Reader::err_at(WireErrorKind::InvalidValue, "kind", 7)),
    };
    r.finish()?;
    Ok(item)
}

/// Committed evidence for one type-7 lifecycle event.
///
/// `event_bytes` must be the exact authority-event bytes committed by the
/// journal sections.  `evidence.certificate_package` must be `None`: the only
/// certificate package admitted by this verifier is the kind-1 item itself.
#[derive(Debug)]
pub struct LifecycleOccurrence<'a> {
    /// Exact type-7 authority-event bytes.
    pub event_bytes: &'a [u8],
    /// Authorization evidence committed beside the event.
    pub evidence: LifecycleEvidence<'a>,
}

/// Committed evidence for one type-11 root activation.
#[derive(Debug)]
pub struct RootTransitionOccurrence<'a> {
    /// Exact type-11 authority-event bytes.
    pub event_bytes: &'a [u8],
    /// Witness, parent, threshold and approval evidence for that event.
    pub evidence: RootActivationEvidence<'a>,
}

/// Committed evidence for one type-8 repository binding.
///
/// The caller supplies the exact committed event and the binding payload it
/// already wire- and authorization-verified for that journal position. This
/// verifier binds the two together and replays the state transition; it does
/// not re-run the policy or identity replay needed to authorize new bindings.
#[derive(Debug)]
pub struct RepoBindingOccurrence<'a> {
    /// Exact type-8 authority-event bytes.
    pub event_bytes: &'a [u8],
    /// Decoded binding verified by the caller at this event's position.
    pub binding: RepoBinding,
}

/// Why section-7 cold-trust verification failed.
#[derive(Debug)]
pub enum ColdTrustError {
    /// One item was not in the closed canonical grammar.
    Item(WireError),
    /// Canonical item ordering, uniqueness or bootstrap cardinality failed.
    Ordering(WireError),
    /// The cold bootstrap package did not validate under the external pin.
    Bootstrap(BootstrapError),
    /// A certificate lifecycle rule failed.
    Lifecycle(LifecycleError),
    /// A root activation failed replay.
    RootActivation(RootActivationError),
    /// A required committed type-7/type-11 occurrence is missing.
    MissingOccurrence {
        /// Sequence named by the section-7 item.
        seq: u64,
    },
    /// Two committed occurrences claim the same journal sequence.
    DuplicateOccurrence {
        /// Repeated sequence.
        seq: u64,
    },
    /// Committed occurrence evidence was not referenced by any section-7 item.
    UnusedOccurrence {
        /// Unused sequence.
        seq: u64,
    },
    /// An item and its committed event or genesis disagree.
    ScopeMismatch {
        /// Mismatching field.
        field: &'static str,
        /// Item-relative or semantic offset when one exists; zero for state comparisons.
        offset: usize,
    },
    /// The pinned root material does not derive the pinned root Key_ID.
    RootPinMismatch,
    /// The native hasher returned the wrong width or an unstable digest.
    NativeHashMismatch,
}

impl ColdTrustError {
    /// Stable machine-readable code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Item(e) | Self::Ordering(e) => e.kind.code(),
            Self::Bootstrap(BootstrapError::Genesis(e)) => e.kind.code(),
            Self::Bootstrap(BootstrapError::Pin(_)) => "ERR_PIN_MISMATCH",
            Self::Bootstrap(BootstrapError::RootSignature) => "ERR_BOOTSTRAP_ROOT_SIGNATURE",
            Self::Bootstrap(BootstrapError::RootLedger(_)) => "ERR_BOOTSTRAP_ROOT_LEDGER",
            Self::Bootstrap(BootstrapError::TemplateSignature { .. }) => {
                "ERR_BOOTSTRAP_TEMPLATE_SIGNATURE"
            }
            Self::Bootstrap(BootstrapError::NotFirstBinding) => "ERR_BOOTSTRAP_NOT_FIRST_BINDING",
            Self::Bootstrap(BootstrapError::Binding(_)) => "ERR_BOOTSTRAP_BINDING",
            Self::Bootstrap(BootstrapError::OwnerMismatch) => "ERR_BOOTSTRAP_OWNER_MISMATCH",
            Self::Bootstrap(BootstrapError::PolicyEpochMismatch) => {
                "ERR_BOOTSTRAP_POLICY_EPOCH_MISMATCH"
            }
            Self::Bootstrap(BootstrapError::MissingThreshold) => "ERR_BOOTSTRAP_MISSING_THRESHOLD",
            Self::Lifecycle(_) => "ERR_CERTIFICATE_LIFECYCLE",
            Self::RootActivation(e) => e.code(),
            Self::MissingOccurrence { .. } => "ERR_COLD_TRUST_MISSING_OCCURRENCE",
            Self::DuplicateOccurrence { .. } => "ERR_COLD_TRUST_DUPLICATE_OCCURRENCE",
            Self::UnusedOccurrence { .. } => "ERR_COLD_TRUST_UNUSED_OCCURRENCE",
            Self::ScopeMismatch { .. } => "ERR_COLD_TRUST_SCOPE_MISMATCH",
            Self::RootPinMismatch => "ERR_COLD_TRUST_ROOT_PIN_MISMATCH",
            Self::NativeHashMismatch => "ERR_COLD_TRUST_NATIVE_HASH_MISMATCH",
        }
    }
}

impl fmt::Display for ColdTrustError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Item(e) | Self::Ordering(e) => write!(f, "{} at byte {}", self.code(), e.offset),
            Self::ScopeMismatch { field, offset } => {
                write!(f, "{} in {field} at byte {offset}", self.code())
            }
            Self::MissingOccurrence { seq }
            | Self::DuplicateOccurrence { seq }
            | Self::UnusedOccurrence { seq } => write!(f, "{} at sequence {seq}", self.code()),
            _ => f.write_str(self.code()),
        }
    }
}
impl std::error::Error for ColdTrustError {}

impl From<WireError> for ColdTrustError {
    fn from(error: WireError) -> Self {
        Self::Item(error)
    }
}
impl From<BootstrapError> for ColdTrustError {
    fn from(error: BootstrapError) -> Self {
        Self::Bootstrap(error)
    }
}
impl From<LifecycleError> for ColdTrustError {
    fn from(error: LifecycleError) -> Self {
        Self::Lifecycle(error)
    }
}
impl From<RootActivationError> for ColdTrustError {
    fn from(error: RootActivationError) -> Self {
        Self::RootActivation(error)
    }
}

/// Successful cold section-7 verification.
#[derive(Debug)]
pub struct VerifiedColdTrust {
    /// Genesis package and unique first binding verified under the external pin.
    pub bootstrap: ValidatedBootstrap,
    /// Certificate state after every committed lifecycle and root activation.
    pub lifecycle: CertificateLifecycle,
    /// Strict-root leaf evidence accumulated by bootstrap, certificates and transitions.
    pub root_ledger: RootQLedger,
    /// Certificate payload IDs whose section-7 trust items were consumed.
    pub certificate_ids: Vec<[u8; 48]>,
    /// Compact root-transition chain in canonical order.
    pub root_transitions: Vec<Section7Kind2>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum ItemKey {
    Bootstrap,
    Certificate([u8; 48]),
    Transition(u64),
}

fn certificate_id<H: ObjectHasher>(package: &[u8], hasher: &H) -> Result<[u8; 48], ColdTrustError> {
    let decoded =
        logkeycert_v2::decode_package(package, &ProfileSet::all()).map_err(ColdTrustError::Item)?;
    Ok(hasher.digest(&decoded.payload).to_array())
}

fn item_key<H: ObjectHasher>(item: &TrustItem, hasher: &H) -> Result<ItemKey, ColdTrustError> {
    match item {
        TrustItem::ColdBootstrap(_) => Ok(ItemKey::Bootstrap),
        TrustItem::Certificate(cert) => {
            certificate_id(&cert.cert_package, hasher).map(ItemKey::Certificate)
        }
        TrustItem::RootTransition(transition) => Ok(ItemKey::Transition(transition.seq)),
    }
}

fn ordering_error(kind: WireErrorKind, field: &'static str, offset: usize) -> ColdTrustError {
    ColdTrustError::Ordering(Reader::err_at(kind, field, offset))
}

fn native_hash_alg(expected_alg: &[u8]) -> Option<HashAlg> {
    match expected_alg {
        b"sha384" => Some(HashAlg::Sha384),
        b"sha512" => Some(HashAlg::Sha512),
        _ => None,
    }
}

fn native_digest(
    hasher: &dyn NativeHasher,
    expected_alg: &[u8],
    bytes: &[u8],
) -> Result<Vec<u8>, ColdTrustError> {
    let Some(alg) = native_hash_alg(expected_alg) else {
        return Err(ColdTrustError::NativeHashMismatch);
    };
    match hasher.hash(alg, bytes) {
        Some(digest) if digest.len() == alg.width() => Ok(digest),
        _ => Err(ColdTrustError::NativeHashMismatch),
    }
}

fn authority_header_digest(
    hasher: &dyn NativeHasher,
    expected_alg: &[u8],
    event_bytes: &[u8],
) -> Result<Vec<u8>, ColdTrustError> {
    let Some(alg) = native_hash_alg(expected_alg) else {
        return Err(ColdTrustError::NativeHashMismatch);
    };
    let header_len = 65usize.saturating_add(alg.width());
    let Some(header) = event_bytes.get(..header_len) else {
        return Err(ColdTrustError::NativeHashMismatch);
    };
    native_digest(hasher, expected_alg, header)
}

fn check_hash_binding(
    actual: &[u8],
    expected: &[u8],
    field: &'static str,
) -> Result<(), ColdTrustError> {
    if actual == expected {
        Ok(())
    } else {
        Err(ColdTrustError::ScopeMismatch { field, offset: 0 })
    }
}

type OccurrenceMap = BTreeMap<u64, (usize, authority_event::AuthorityEvent)>;

fn occurrence_maps<'a>(
    lifecycle_events: &'a [LifecycleOccurrence<'a>],
    root_events: &'a [RootTransitionOccurrence<'a>],
    enabled: &ProfileSet,
) -> Result<(OccurrenceMap, OccurrenceMap), ColdTrustError> {
    let mut lifecycle = BTreeMap::new();
    for (index, occurrence) in lifecycle_events.iter().enumerate() {
        let event = authority_event::decode(occurrence.event_bytes, enabled)
            .map_err(ColdTrustError::Item)?;
        if event.event_type != EventType::LogKeyLifecycle {
            return Err(ColdTrustError::ScopeMismatch {
                field: "lifecycleEvent.type",
                offset: 0,
            });
        }
        if occurrence.evidence.certificate_package.is_some() {
            return Err(ColdTrustError::ScopeMismatch {
                field: "certificatePackage",
                offset: 0,
            });
        }
        let seq = event.seq;
        if lifecycle.insert(seq, (index, event)).is_some() {
            return Err(ColdTrustError::DuplicateOccurrence { seq });
        }
    }
    let mut roots = BTreeMap::new();
    for (index, occurrence) in root_events.iter().enumerate() {
        let event = authority_event::decode(occurrence.event_bytes, enabled)
            .map_err(ColdTrustError::Item)?;
        if event.event_type != EventType::RootActivated {
            return Err(ColdTrustError::ScopeMismatch {
                field: "rootEvent.type",
                offset: 0,
            });
        }
        let seq = event.seq;
        if roots.insert(seq, (index, event)).is_some() {
            return Err(ColdTrustError::DuplicateOccurrence { seq });
        }
    }
    Ok((lifecycle, roots))
}

type RepoBindingMap = BTreeMap<u64, (usize, authority_event::AuthorityEvent)>;

fn repo_binding_occurrences(
    repo_bindings: &[RepoBindingOccurrence<'_>],
    enabled: &ProfileSet,
    domain: [u8; 16],
    journal: [u8; 16],
) -> Result<RepoBindingMap, ColdTrustError> {
    let mut map = BTreeMap::new();
    for (index, occurrence) in repo_bindings.iter().enumerate() {
        let event = authority_event::decode(occurrence.event_bytes, enabled)
            .map_err(ColdTrustError::Item)?;
        if event.event_type != EventType::RepoBound || event.domain != domain {
            return Err(ColdTrustError::ScopeMismatch {
                field: "repoBindingEvent.type",
                offset: 0,
            });
        }
        let Body::RepoBound {
            journal: event_journal,
            binding_payload,
            ..
        } = &event.body
        else {
            return Err(ColdTrustError::ScopeMismatch {
                field: "repoBindingEvent.body",
                offset: 0,
            });
        };
        if *event_journal != journal {
            return Err(ColdTrustError::ScopeMismatch {
                field: "repoBindingEvent.journal",
                offset: 0,
            });
        }
        let canonical = occurrence.binding.encode().ok();
        if canonical.as_deref() != Some(binding_payload.as_slice()) {
            return Err(ColdTrustError::ScopeMismatch {
                field: "repoBinding",
                offset: 0,
            });
        }
        let seq = event.seq;
        if map.insert(seq, (index, event)).is_some() {
            return Err(ColdTrustError::DuplicateOccurrence { seq });
        }
    }
    Ok(map)
}

/// Verifies cold trust for the items of capsule section 7.
///
/// `first_binding` is the unique first repository-binding evidence already
/// required by bootstrap admission. `repo_bindings` are the committed type-8
/// binding events verified by the caller. `lifecycle_events` and `root_events`
/// are the committed event/sidecar evidence selected by the proof composer.
/// Certificate activations and root transitions must be referenced by section
/// items; revocations and repository bindings are replayed from their committed
/// journal positions. Supplying an unreferenced activation or root-transition
/// occurrence is a proof error, not silent ignored input.
#[allow(clippy::too_many_arguments)]
pub fn verify_cold_trust<H, V>(
    items: &[&[u8]],
    pin: &PinFile,
    first_binding: FirstBinding<'_>,
    repo_bindings: &[RepoBindingOccurrence<'_>],
    lifecycle_events: &[LifecycleOccurrence<'_>],
    root_events: &[RootTransitionOccurrence<'_>],
    enabled: &ProfileSet,
    hasher: &H,
    native_hasher: &dyn NativeHasher,
    bootstrap_verifier: &V,
    composite_root_verifier: Option<&dyn CompositeCertificateVerifier>,
    root_digest_hasher: &dyn AuthDigest,
    root_signatures: &dyn RootSigCheck,
) -> Result<VerifiedColdTrust, ColdTrustError>
where
    H: ObjectHasher,
    V: BootstrapSignatureVerifier,
{
    let mut decoded = Vec::with_capacity(items.len());
    for bytes in items {
        decoded.push(decode_item(bytes, enabled).map_err(ColdTrustError::Item)?);
    }

    let mut previous_key = None;
    let mut bootstrap_count = 0usize;
    for item in &decoded {
        let key = item_key(item, hasher)?;
        if matches!(key, ItemKey::Bootstrap) {
            bootstrap_count = bootstrap_count.saturating_add(1);
        }
        if previous_key.is_some_and(|previous| previous >= key) {
            return Err(ordering_error(WireErrorKind::InvalidValue, "itemOrder", 0));
        }
        previous_key = Some(key);
    }
    if bootstrap_count != 1 {
        return Err(ordering_error(
            WireErrorKind::Malformed,
            "coldBootstrapPackage",
            0,
        ));
    }
    let Some(TrustItem::ColdBootstrap(bootstrap_bytes)) = decoded.first() else {
        return Err(ordering_error(
            WireErrorKind::Malformed,
            "coldBootstrapPackage",
            0,
        ));
    };

    let mut root_ledger = RootQLedger::default();
    let bootstrap = bootstrap_validator::validate(
        bootstrap_bytes,
        pin,
        first_binding,
        enabled,
        hasher,
        bootstrap_verifier,
        &mut root_ledger,
    )?;
    let genesis = bootstrap.genesis.body().map_err(BootstrapError::Genesis)?;
    let root = RootPin::new(
        bootstrap.genesis.event.domain,
        genesis.root_profile,
        genesis.root_algorithm.clone(),
        genesis.root_key_bytes.clone(),
    )
    .map_err(|_| ColdTrustError::RootPinMismatch)?;
    if root.root_key_id != genesis.root_key_id || root.root_key_id != pin.root_id {
        return Err(ColdTrustError::RootPinMismatch);
    }
    let mut lifecycle = CertificateLifecycle::new(
        bootstrap.genesis.event.domain,
        genesis.journal_log,
        enabled.clone(),
        root,
    )?;

    let (lifecycle_map, root_map) = occurrence_maps(lifecycle_events, root_events, enabled)?;
    let repo_map = repo_binding_occurrences(
        repo_bindings,
        enabled,
        bootstrap.genesis.event.domain,
        genesis.journal_log,
    )?;
    if !repo_bindings
        .iter()
        .any(|occurrence| occurrence.binding == bootstrap.first_binding)
    {
        return Err(ColdTrustError::ScopeMismatch {
            field: "firstRepoBinding",
            offset: 0,
        });
    }
    let mut used_lifecycle = BTreeSet::new();
    let mut used_roots = BTreeSet::new();

    let mut certificates = Vec::new();
    let mut transitions = Vec::new();
    for item in &decoded {
        match item {
            TrustItem::ColdBootstrap(_) => {}
            TrustItem::Certificate(cert) => certificates.push(cert),
            TrustItem::RootTransition(transition) => transitions.push(transition.clone()),
        }
    }
    crate::root_transition::check_items(&transitions).map_err(ColdTrustError::Ordering)?;
    if transitions
        .first()
        .is_some_and(|transition| transition.old_root != genesis.root_key_id)
    {
        return Err(ColdTrustError::ScopeMismatch {
            field: "oldRoot",
            offset: 0,
        });
    }

    let bootstrap_digest = native_digest(
        native_hasher,
        &genesis.native_hash,
        &bootstrap.genesis.genesis,
    )?;
    let mut bootstrap_cert_ids = BTreeSet::new();
    for package in &bootstrap.genesis.cert_packages {
        let cert_id = certificate_id(package, hasher)?;
        bootstrap_cert_ids.insert(cert_id);
    }

    let mut seq0_ids = BTreeSet::new();
    for cert in certificates.iter().filter(|cert| cert.activation_seq == 0) {
        let cert_id = certificate_id(&cert.cert_package, hasher)?;
        let matching_package = bootstrap.genesis.cert_packages.iter().find(|package| {
            certificate_id(package, hasher).is_ok_and(|package_id| package_id == cert_id)
        });
        if !bootstrap_cert_ids.contains(&cert_id) || matching_package != Some(&cert.cert_package) {
            return Err(ColdTrustError::ScopeMismatch {
                field: "certPackage",
                offset: 0,
            });
        }
        check_hash_binding(
            &bootstrap_digest,
            &cert.lifecycle_header_hash,
            "lifecycleHeaderHash",
        )?;
        seq0_ids.insert(cert_id);
    }
    if seq0_ids != bootstrap_cert_ids {
        return Err(ordering_error(
            WireErrorKind::Malformed,
            "bootstrapCertificate",
            0,
        ));
    }

    for package in &bootstrap.genesis.cert_packages {
        let cert_id = certificate_id(package, hasher)?;
        lifecycle.activate_bootstrap(
            cert_id,
            package,
            &mut root_ledger,
            composite_root_verifier,
            genesis.closed_at_ms,
        )?;
    }

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Scheduled {
        Certificate(usize),
        Revocation,
        Binding,
        Root(usize),
    }
    let mut schedule: BTreeMap<u64, Scheduled> = BTreeMap::new();
    for (index, cert) in certificates.iter().enumerate() {
        if cert.activation_seq != 0
            && schedule
                .insert(cert.activation_seq, Scheduled::Certificate(index))
                .is_some()
        {
            return Err(ordering_error(
                WireErrorKind::InvalidValue,
                "activationSeq",
                0,
            ));
        }
    }
    for (seq, (_, event)) in &lifecycle_map {
        let Body::LogKeyLifecycle(body) = &event.body else {
            return Err(ColdTrustError::ScopeMismatch {
                field: "lifecycleEvent.body",
                offset: 0,
            });
        };
        if matches!(body.op, 2 | 4) && schedule.insert(*seq, Scheduled::Revocation).is_some() {
            return Err(ordering_error(
                WireErrorKind::InvalidValue,
                "lifecycleSeq",
                0,
            ));
        }
    }
    for seq in repo_map.keys() {
        if schedule.insert(*seq, Scheduled::Binding).is_some() {
            return Err(ordering_error(
                WireErrorKind::InvalidValue,
                "repoBindingSeq",
                0,
            ));
        }
    }
    for (index, transition) in transitions.iter().enumerate() {
        if schedule
            .insert(transition.seq, Scheduled::Root(index))
            .is_some()
        {
            return Err(ordering_error(WireErrorKind::InvalidValue, "seq", 0));
        }
    }

    let mut activation_state = RootActivationState {
        domain: bootstrap.genesis.event.domain,
        journal: genesis.journal_log,
        root: Some(genesis.root_key_id),
        epoch: 0,
        profile: genesis.root_profile,
        bound_repositories: BTreeMap::new(),
        halted: false,
    };

    for (seq, scheduled) in schedule {
        match scheduled {
            Scheduled::Certificate(index) => {
                let Some(cert) = certificates.get(index).copied() else {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "activationSeq",
                        offset: 0,
                    });
                };
                let Some((occurrence_index, event)) = lifecycle_map.get(&seq) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let Some(occurrence) = lifecycle_events.get(*occurrence_index) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let digest = authority_header_digest(
                    native_hasher,
                    &genesis.native_hash,
                    occurrence.event_bytes,
                )?;
                check_hash_binding(&digest, &cert.lifecycle_header_hash, "lifecycleHeaderHash")?;
                let cert_id = certificate_id(&cert.cert_package, hasher)?;
                let Body::LogKeyLifecycle(body) = &event.body else {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "lifecycleEvent.body",
                        offset: 0,
                    });
                };
                if body.cert != cert_id {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "cert",
                        offset: 0,
                    });
                }
                let evidence = LifecycleEvidence {
                    certificate_package: Some(&cert.cert_package),
                    package_list: occurrence.evidence.package_list,
                    policy_epoch: occurrence.evidence.policy_epoch,
                    prior_policy: occurrence.evidence.prior_policy,
                    signers: occurrence.evidence.signers,
                    admin_threshold: occurrence.evidence.admin_threshold,
                    signature_verifier: occurrence.evidence.signature_verifier,
                    composite_root_verifier: occurrence.evidence.composite_root_verifier,
                    at_ms: occurrence.evidence.at_ms,
                };
                lifecycle.apply_lifecycle_event(event, &evidence, &mut root_ledger)?;
                used_lifecycle.insert(seq);
            }
            Scheduled::Revocation => {
                let Some((occurrence_index, event)) = lifecycle_map.get(&seq) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let Some(occurrence) = lifecycle_events.get(*occurrence_index) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let evidence = LifecycleEvidence {
                    certificate_package: None,
                    package_list: occurrence.evidence.package_list,
                    policy_epoch: occurrence.evidence.policy_epoch,
                    prior_policy: occurrence.evidence.prior_policy,
                    signers: occurrence.evidence.signers,
                    admin_threshold: occurrence.evidence.admin_threshold,
                    signature_verifier: occurrence.evidence.signature_verifier,
                    composite_root_verifier: occurrence.evidence.composite_root_verifier,
                    at_ms: occurrence.evidence.at_ms,
                };
                lifecycle.apply_lifecycle_event(event, &evidence, &mut root_ledger)?;
                used_lifecycle.insert(seq);
            }
            Scheduled::Binding => {
                let Some((occurrence_index, _)) = repo_map.get(&seq) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let Some(occurrence) = repo_bindings.get(*occurrence_index) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                lifecycle.apply_repo_binding(&occurrence.binding, seq)?;
                if let Some(root) = activation_state.root {
                    activation_state
                        .bound_repositories
                        .insert(occurrence.binding.ctx.repo, root);
                }
            }
            Scheduled::Root(index) => {
                let Some(transition) = transitions.get(index) else {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "seq",
                        offset: 0,
                    });
                };
                let Some((occurrence_index, event)) = root_map.get(&seq) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let Some(occurrence) = root_events.get(*occurrence_index) else {
                    return Err(ColdTrustError::MissingOccurrence { seq });
                };
                let digest = authority_header_digest(
                    native_hasher,
                    &genesis.native_hash,
                    occurrence.event_bytes,
                )?;
                if transition.type11_header.0 != genesis.native_hash
                    || transition.type11_header.1 != digest
                {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "type11Header",
                        offset: 0,
                    });
                }
                let Body::RootActivated(body) = &event.body else {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "rootEvent.body",
                        offset: 0,
                    });
                };
                if body.old_root != transition.old_root
                    || body.new_root != transition.new_root
                    || body.next_epoch != transition.next_epoch
                {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "rootTransition",
                        offset: 0,
                    });
                }
                if occurrence.evidence.witnessed_payload != occurrence.event_bytes {
                    return Err(ColdTrustError::ScopeMismatch {
                        field: "witnessedPayload",
                        offset: 0,
                    });
                }
                let activation = root_activation_replay::replay_root_activation(
                    &mut activation_state,
                    event,
                    &occurrence.evidence,
                    root_digest_hasher,
                    root_signatures,
                    &mut root_ledger,
                )?;
                lifecycle.apply_root_activation(&activation, seq, &mut root_ledger)?;
                activation_state.root = Some(activation.new_root);
                activation_state.epoch = activation.epoch;
                activation_state.bound_repositories = activation.repositories;
                used_roots.insert(seq);
            }
        }
    }

    for seq in lifecycle_map.keys() {
        if !used_lifecycle.contains(seq) {
            return Err(ColdTrustError::UnusedOccurrence { seq: *seq });
        }
    }
    for seq in root_map.keys() {
        if !used_roots.contains(seq) {
            return Err(ColdTrustError::UnusedOccurrence { seq: *seq });
        }
    }

    let certificate_ids = certificates
        .iter()
        .map(|cert| certificate_id(&cert.cert_package, hasher))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(VerifiedColdTrust {
        bootstrap,
        lifecycle,
        root_ledger,
        certificate_ids,
        root_transitions: transitions,
    })
}

#[cfg(test)]
mod tests;
