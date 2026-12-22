//! Independent custody coverage and acknowledgement binding (M8-1.7).
//!
//! This module composes the recovery sealing ports without owning plaintext,
//! signing keys, backup bytes or operator credentials. A coverage receipt is
//! constructed only after exact independent rereads, contiguous journal facts,
//! key availability, authenticated safety floors and operator-separation facts
//! have all checked out. Service code can require the resulting typed receipt
//! before representing a committed effect as acknowledged.

use std::collections::BTreeSet;
use std::error::Error;
use std::fmt;

use pqvcs_server_core::error::StorageFailure;

use crate::recovery::{
    compare_safety_floors, AuthenticatedSafetyFloors, CustodyReceipt, IndependentRecoveryCustodian,
    RecoveryError, RecoveryJournalHead, RecoveryKeyCustody, RecoveryManifestAuthenticator,
    RecoveryStore, SafetyFloorAuthenticator, SafetyFloors, SealedJournalEntry, SealedSnapshot,
};
use crate::sha384;

const COVERAGE_STATEMENT_TAG: &[u8] = b"pqvcs/hosted-store/custody-coverage/v1\0";
const SEPARATION_TAG: &[u8] = b"pqvcs/hosted-store/operator-separation/v1\0";
const MAX_COVERAGE_SIGNATURE_BYTES: usize = 16_384;
const ARTIFACT_SNAPSHOT: u64 = 1;
const ARTIFACT_JOURNAL_ENTRY: u64 = 2;

/// One opaque operator or capability identity and its independently asserted domains.
///
/// The identifiers are evidence inputs, not proof by themselves. They are bound
/// into every coverage statement so a profile that cannot even represent distinct
/// administration, access and failure domains fails closed before bytes move.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct CustodyOperator {
    /// Opaque capability/operator identifier.
    pub operator: [u8; 16],
    /// Domain in which administration is independently controlled.
    pub administration_domain: [u8; 16],
    /// Domain from which access is independently mediated.
    pub access_domain: [u8; 16],
    /// Failure domain independently observed for this capability.
    pub failure_domain: [u8; 16],
}

impl CustodyOperator {
    fn check(&self, role: &'static str) -> Result<(), CustodyCoverageError> {
        if self.operator == [0; 16]
            || self.administration_domain == [0; 16]
            || self.access_domain == [0; 16]
            || self.failure_domain == [0; 16]
        {
            return Err(CustodyCoverageError::OperatorSeparation(role));
        }
        Ok(())
    }

    fn encode(&self, role: &[u8], out: &mut Vec<u8>) {
        out.extend_from_slice(&(role.len() as u64).to_be_bytes());
        out.extend_from_slice(role);
        out.extend_from_slice(&self.operator);
        out.extend_from_slice(&self.administration_domain);
        out.extend_from_slice(&self.access_domain);
        out.extend_from_slice(&self.failure_domain);
    }
}

/// Validated separation facts for the six custody-sensitive capabilities.
///
/// Real lanes must still independently observe these domains. This type is the
/// local fail-closed contract: shared identifiers, shared administration, shared
/// access mediation or a shared failure domain are never treated as independent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyOperatorSeparation {
    signer: CustodyOperator,
    operator: CustodyOperator,
    backup_custodian: CustodyOperator,
    database_administrator: CustodyOperator,
    exporter: CustodyOperator,
    restore_approver: CustodyOperator,
}

impl CustodyOperatorSeparation {
    /// Validates distinct operators and pairwise-distinct administrative,
    /// access and failure domains for every custody-sensitive role.
    pub fn new(
        signer: CustodyOperator,
        operator: CustodyOperator,
        backup_custodian: CustodyOperator,
        database_administrator: CustodyOperator,
        exporter: CustodyOperator,
        restore_approver: CustodyOperator,
    ) -> Result<Self, CustodyCoverageError> {
        let separation = Self {
            signer,
            operator,
            backup_custodian,
            database_administrator,
            exporter,
            restore_approver,
        };
        separation.check()?;
        Ok(separation)
    }

    fn roles(&self) -> [(&'static str, &CustodyOperator); 6] {
        [
            ("signer", &self.signer),
            ("operator", &self.operator),
            ("backup-custodian", &self.backup_custodian),
            ("database-administrator", &self.database_administrator),
            ("exporter", &self.exporter),
            ("restore-approver", &self.restore_approver),
        ]
    }

    fn check(&self) -> Result<(), CustodyCoverageError> {
        let roles = self.roles();
        let mut operators = BTreeSet::new();
        let mut administration = BTreeSet::new();
        let mut access = BTreeSet::new();
        let mut failure = BTreeSet::new();
        for (role, operator) in roles {
            operator.check(role)?;
            if !operators.insert(operator.operator)
                || !administration.insert(operator.administration_domain)
                || !access.insert(operator.access_domain)
                || !failure.insert(operator.failure_domain)
            {
                return Err(CustodyCoverageError::OperatorSeparation(role));
            }
        }
        Ok(())
    }

    /// Returns the backup-custodian identity bound into coverage statements.
    pub const fn backup_custodian(&self) -> &CustodyOperator {
        &self.backup_custodian
    }

    /// Canonical fixed-order representation of the validated separation facts.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = SEPARATION_TAG.to_vec();
        for (role, operator) in self.roles() {
            operator.encode(role.as_bytes(), &mut out);
        }
        out
    }

    /// SHA-384 binding the exact validated separation facts.
    pub fn digest(&self) -> [u8; 48] {
        sha384(&self.canonical_bytes())
    }
}

/// Independent backup-custody port able to attest a canonical coverage statement.
///
/// Implementations must be in the separate backup custody failure domain. The
/// receipt is expected to be a signature or equivalent non-forgeable attestation
/// over `CoverageStatement::canonical_bytes`; opaque write success is not enough.
pub trait CoverageCustodian: IndependentRecoveryCustodian {
    /// Attests complete coverage of the exact canonical statement.
    ///
    /// Repeating this operation for the identical statement must be inert at the
    /// logical effect level: either return the same attestation or return a fresh
    /// non-mutating signature over the same bytes. It must never be used as a
    /// substitute write or as authorization for a different scope, sequence or head.
    fn attest_coverage(
        &self,
        statement: &CoverageStatement,
    ) -> Result<CustodyReceipt, RecoveryError>;
}

/// Verification of the backup custodian's coverage attestation under independent pins.
pub trait CoverageReceiptVerifier {
    /// Verifies the exact canonical statement/receipt pair.
    fn verify_coverage_receipt(&self, statement: &[u8], receipt: &[u8]) -> bool;
}

/// Artifact whose independent coverage was checked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoverageArtifact {
    /// A sealed snapshot at the journal head named in its manifest.
    Snapshot,
    /// One ordered committed journal entry and its required encrypted bytes.
    JournalEntry,
}

impl CoverageArtifact {
    fn number(self) -> u64 {
        match self {
            Self::Snapshot => ARTIFACT_SNAPSHOT,
            Self::JournalEntry => ARTIFACT_JOURNAL_ENTRY,
        }
    }
}

/// Canonical statement binding artifact, scope, journal head, key version,
/// compared floors and operator separation for one coverage receipt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoverageStatement {
    /// Exact hosted scope digest.
    pub scope: [u8; 48],
    /// Covered artifact kind.
    pub artifact: CoverageArtifact,
    /// Journal sequence represented by the artifact.
    pub sequence: u64,
    /// Journal hash-chain head at `sequence`.
    pub journal_head: [u8; 48],
    /// Scoped key version required by the covered ciphertext.
    pub key_version: u64,
    /// Snapshot identifier, or zero for a journal-entry statement.
    pub snapshot_id: [u8; 48],
    /// Floors carried by the covered snapshot or journal entry.
    pub covered_floors: SafetyFloors,
    /// Independently authenticated floors that had to be covered.
    pub required_floors: SafetyFloors,
    /// Digest of the validated operator-separation facts.
    pub separation_digest: [u8; 48],
    /// Backup-custodian identity bound to this statement.
    pub backup_custodian: [u8; 16],
}

impl CoverageStatement {
    /// Canonical fixed-width bytes covered by the independent custody receipt.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        let mut out = COVERAGE_STATEMENT_TAG.to_vec();
        out.extend_from_slice(&self.scope);
        out.extend_from_slice(&self.artifact.number().to_be_bytes());
        out.extend_from_slice(&self.sequence.to_be_bytes());
        out.extend_from_slice(&self.journal_head);
        out.extend_from_slice(&self.key_version.to_be_bytes());
        out.extend_from_slice(&self.snapshot_id);
        encode_floors(self.covered_floors, &mut out);
        encode_floors(self.required_floors, &mut out);
        out.extend_from_slice(&self.separation_digest);
        out.extend_from_slice(&self.backup_custodian);
        out
    }

    /// SHA-384 of the canonical statement.
    pub fn digest(&self) -> [u8; 48] {
        sha384(&self.canonical_bytes())
    }
}

/// Typed proof that independent coverage existed before acknowledgement.
///
/// Fields are private and there is no deserializer or public constructor. The
/// only way to obtain this value is successful completion of a coverage function
/// in this module, after exact rereads and receipt verification.
#[derive(Debug, Clone)]
pub struct CustodyCoverageReceipt {
    statement: CoverageStatement,
    attestation: CustodyReceipt,
}

impl CustodyCoverageReceipt {
    fn new(
        statement: CoverageStatement,
        attestation: CustodyReceipt,
    ) -> Result<Self, CustodyCoverageError> {
        if attestation.as_bytes().is_empty()
            || attestation.as_bytes().len() > MAX_COVERAGE_SIGNATURE_BYTES
        {
            return Err(CustodyCoverageError::InvalidCoverageReceipt);
        }
        Ok(Self {
            statement,
            attestation,
        })
    }

    /// Returns the exact validated coverage statement.
    pub const fn statement(&self) -> &CoverageStatement {
        &self.statement
    }

    /// Returns the independent attestation bytes for audit evidence.
    pub fn attestation(&self) -> &[u8] {
        self.attestation.as_bytes()
    }

    /// Digest binding both the canonical statement and independent attestation.
    pub fn digest(&self) -> [u8; 48] {
        let mut bytes = self.statement.canonical_bytes();
        bytes.extend_from_slice(&(self.attestation.as_bytes().len() as u64).to_be_bytes());
        bytes.extend_from_slice(self.attestation.as_bytes());
        sha384(&bytes)
    }
}

/// A committed but not yet acknowledged journal effect.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PendingCustodyAcknowledgement {
    scope: [u8; 48],
    sequence: u64,
    journal_head: [u8; 48],
}

impl PendingCustodyAcknowledgement {
    /// Creates a pending acknowledgement fact for one exact committed journal head.
    pub const fn new(scope: [u8; 48], sequence: u64, journal_head: [u8; 48]) -> Self {
        Self {
            scope,
            sequence,
            journal_head,
        }
    }

    /// Converts this pending fact into an acknowledgement only when the receipt
    /// is for the same scope, sequence and exact journal head.
    pub fn acknowledge(
        self,
        coverage: &CustodyCoverageReceipt,
    ) -> Result<CustodyAcknowledgement, CustodyCoverageError> {
        let statement = coverage.statement();
        if statement.artifact != CoverageArtifact::JournalEntry
            || statement.scope != self.scope
            || statement.sequence != self.sequence
            || statement.journal_head != self.journal_head
        {
            return Err(CustodyCoverageError::IncompleteCoverage(
                "acknowledgement-binding",
            ));
        }
        Ok(CustodyAcknowledgement {
            scope: self.scope,
            sequence: self.sequence,
            journal_head: self.journal_head,
            coverage_digest: coverage.digest(),
        })
    }
}

/// Acknowledgement proof constructible only from exact complete custody coverage.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CustodyAcknowledgement {
    scope: [u8; 48],
    sequence: u64,
    journal_head: [u8; 48],
    coverage_digest: [u8; 48],
}

impl CustodyAcknowledgement {
    /// Returns the covered scope digest.
    pub const fn scope(&self) -> &[u8; 48] {
        &self.scope
    }

    /// Returns the covered journal sequence.
    pub const fn sequence(&self) -> u64 {
        self.sequence
    }

    /// Returns the exact covered journal head.
    pub const fn journal_head(&self) -> &[u8; 48] {
        &self.journal_head
    }

    /// Returns the coverage receipt digest required for this acknowledgement.
    pub const fn coverage_digest(&self) -> &[u8; 48] {
        &self.coverage_digest
    }
}

/// Custody coverage validation errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CustodyCoverageError {
    /// A bounded or canonical input was malformed.
    Malformed(&'static str),
    /// Operator independence facts are absent, shared or malformed.
    OperatorSeparation(&'static str),
    /// Sealing, journal, floor or key validation failed.
    Recovery(RecoveryError),
    /// Durable recovery storage failed or contradicted its read-back.
    Storage(StorageFailure),
    /// Exact independent coverage is incomplete or does not bind the artifact.
    IncompleteCoverage(&'static str),
    /// The coverage attestation is missing, malformed or cryptographically invalid.
    InvalidCoverageReceipt,
}

impl CustodyCoverageError {
    /// Stable machine-readable custody coverage error code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::Malformed(_) => "ERR_CUSTODY_COVERAGE_MALFORMED",
            Self::OperatorSeparation(_) => "ERR_CUSTODY_OPERATOR_SEPARATION",
            Self::Recovery(error) => error.code(),
            Self::Storage(error) => error.code(),
            Self::IncompleteCoverage(_) => "ERR_CUSTODY_COVERAGE_INCOMPLETE",
            Self::InvalidCoverageReceipt => "ERR_CUSTODY_COVERAGE_RECEIPT",
        }
    }
}

impl fmt::Display for CustodyCoverageError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(field)
            | Self::OperatorSeparation(field)
            | Self::IncompleteCoverage(field) => write!(f, "{}: {field}", self.code()),
            Self::Recovery(error) => write!(f, "{error}"),
            Self::Storage(error) => write!(f, "{}: {error:?}", self.code()),
            Self::InvalidCoverageReceipt => f.write_str(self.code()),
        }
    }
}

impl Error for CustodyCoverageError {}

impl From<RecoveryError> for CustodyCoverageError {
    fn from(error: RecoveryError) -> Self {
        Self::Recovery(error)
    }
}

impl From<StorageFailure> for CustodyCoverageError {
    fn from(error: StorageFailure) -> Self {
        Self::Storage(error)
    }
}

fn encode_floor(floor: crate::recovery::SafetyFloor, out: &mut Vec<u8>) {
    out.extend_from_slice(&floor.revision.to_be_bytes());
    out.extend_from_slice(&floor.digest);
}

fn encode_floors(floors: SafetyFloors, out: &mut Vec<u8>) {
    encode_floor(floors.policy, out);
    encode_floor(floors.roster, out);
    encode_floor(floors.publication, out);
    encode_floor(floors.writer_fence, out);
    encode_floor(floors.deletion, out);
    encode_floor(floors.revocation, out);
    encode_floor(floors.cancellation, out);
}

fn check_key_available<K: RecoveryKeyCustody + ?Sized>(
    keys: &K,
    scope: &[u8; 48],
    version: u64,
) -> Result<(), CustodyCoverageError> {
    if version == 0 || !keys.key_available(scope, version) {
        return Err(RecoveryError::KeyUnavailable.into());
    }
    let active = keys.active_key_version(scope)?;
    if active < version {
        return Err(RecoveryError::KeyUnavailable.into());
    }
    Ok(())
}

fn check_journal_entry(entry: &SealedJournalEntry) -> Result<(), CustodyCoverageError> {
    if entry.sequence == 0
        || entry.key_version == 0
        || entry.ciphertext.is_empty()
        || entry.ciphertext.len() > crate::recovery::MAX_RECOVERY_BYTES
    {
        return Err(CustodyCoverageError::Malformed("journal fields"));
    }
    if sha384(&entry.canonical_bytes()) != entry.entry_hash {
        return Err(RecoveryError::JournalConflict {
            sequence: entry.sequence,
        }
        .into());
    }
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum JournalCoveragePlan {
    Append,
    ReconcileIndependentCopy,
    AlreadyCovered,
}

fn journal_coverage_plan(
    local: RecoveryJournalHead,
    independent: RecoveryJournalHead,
    entry: &SealedJournalEntry,
) -> Result<JournalCoveragePlan, CustodyCoverageError> {
    let next = local
        .sequence
        .checked_add(1)
        .ok_or(CustodyCoverageError::Malformed("journal sequence overflow"))?;
    let binds_next = entry.sequence == next && entry.previous_hash == local.hash;
    if local == independent && binds_next {
        return Ok(JournalCoveragePlan::Append);
    }
    if independent.sequence == entry.sequence && independent.hash == entry.entry_hash && binds_next
    {
        return Ok(JournalCoveragePlan::ReconcileIndependentCopy);
    }
    if local.sequence == entry.sequence && local.hash == entry.entry_hash && independent == local {
        return Ok(JournalCoveragePlan::AlreadyCovered);
    }
    if entry.sequence > next {
        return Err(RecoveryError::JournalGap {
            expected: next,
            actual: entry.sequence,
        }
        .into());
    }
    Err(RecoveryError::JournalConflict {
        sequence: entry.sequence,
    }
    .into())
}

fn attested_receipt<C: CoverageCustodian + ?Sized, V: CoverageReceiptVerifier + ?Sized>(
    custodian: &C,
    verifier: &V,
    statement: CoverageStatement,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    let bytes = statement.canonical_bytes();
    let attestation = custodian.attest_coverage(&statement)?;
    if attestation.as_bytes().is_empty()
        || attestation.as_bytes().len() > MAX_COVERAGE_SIGNATURE_BYTES
        || !verifier.verify_coverage_receipt(&bytes, attestation.as_bytes())
    {
        return Err(CustodyCoverageError::InvalidCoverageReceipt);
    }
    CustodyCoverageReceipt::new(statement, attestation)
}

fn authenticated_required_floors<C, F>(
    custodian: &C,
    scope: &[u8; 48],
    verifier: &F,
) -> Result<AuthenticatedSafetyFloors, CustodyCoverageError>
where
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
{
    let signed = custodian.safety_floors(scope)?;
    Ok(AuthenticatedSafetyFloors::verify(
        &signed, *scope, verifier,
    )?)
}

/// Covers one ordered committed journal entry in independent custody before acknowledgement.
///
/// The arguments are independent ports and are deliberately not grouped into a
/// service-level context object owned by this lower-level crate.
///
/// The function accepts the normal append case, reconciles an exact independent
/// copy left by a crash before local append, and rereads an already covered exact
/// retry without mutating the journal. Any gap, conflict, missing key, missing
/// floor coverage or invalid coverage attestation returns an error and yields no
/// receipt, so no safe API consumer can construct an acknowledgement.
#[allow(clippy::too_many_arguments)]
pub fn cover_journal_entry_before_ack<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    entry: &SealedJournalEntry,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    cover_journal_entry_before_ack_inner(
        store,
        custodian,
        floor_authenticator,
        keys,
        receipt_verifier,
        separation,
        entry,
        None,
    )
}

/// Same as [`cover_journal_entry_before_ack`], additionally recording
/// `coverage_digest` in the store's durable digest index atomically with the
/// local journal append.
#[allow(clippy::too_many_arguments)]
pub fn cover_journal_entry_before_ack_with_digest<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    entry: &SealedJournalEntry,
    coverage_digest: &[u8; 48],
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    cover_journal_entry_before_ack_inner(
        store,
        custodian,
        floor_authenticator,
        keys,
        receipt_verifier,
        separation,
        entry,
        Some(coverage_digest),
    )
}

#[allow(clippy::too_many_arguments)]
fn cover_journal_entry_before_ack_inner<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    entry: &SealedJournalEntry,
    coverage_digest: Option<&[u8; 48]>,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    separation.check()?;
    check_journal_entry(entry)?;
    check_key_available(keys, &entry.scope, entry.key_version)?;

    let local_before = store.recovery_journal_head()?;
    let independent_before = custodian.journal_head(&entry.scope)?;
    let plan = journal_coverage_plan(local_before, independent_before, entry)?;

    if plan == JournalCoveragePlan::Append {
        // A fresh independent write must complete before its bytes are reread and
        // attested. Exact copies already present after a crash are not rewritten.
        let _write_receipt = custodian.store_journal_entry(entry)?;
    }
    let remote = custodian.read_journal(&entry.scope, entry.sequence, entry.sequence)?;
    if remote.as_slice() != std::slice::from_ref(entry) {
        return Err(CustodyCoverageError::IncompleteCoverage("journal-reread"));
    }

    let required = authenticated_required_floors(custodian, &entry.scope, floor_authenticator)?;
    let required_floors = required.floors();
    compare_safety_floors(entry.floors, required)?;

    let statement = CoverageStatement {
        scope: entry.scope,
        artifact: CoverageArtifact::JournalEntry,
        sequence: entry.sequence,
        journal_head: entry.entry_hash,
        key_version: entry.key_version,
        snapshot_id: [0; 48],
        covered_floors: entry.floors,
        required_floors,
        separation_digest: separation.digest(),
        backup_custodian: separation.backup_custodian().operator,
    };
    let coverage = attested_receipt(custodian, receipt_verifier, statement)?;

    if plan != JournalCoveragePlan::AlreadyCovered {
        // The durable local copy records the verified coverage attestation. This
        // also gives crash reconciliation a nonempty receipt without requiring a
        // second write to immutable independent custody.
        let appended = match coverage_digest {
            Some(digest) => {
                store.append_recovery_journal_with_digest(entry, &coverage.attestation, digest)?
            }
            None => store.append_recovery_journal(entry, &coverage.attestation)?,
        };
        if appended.sequence != entry.sequence || appended.hash != entry.entry_hash {
            return Err(CustodyCoverageError::IncompleteCoverage("journal-append"));
        }
    }

    let local_after = store.recovery_journal_head()?;
    let independent_after = custodian.journal_head(&entry.scope)?;
    if local_after != independent_after
        || local_after.sequence != entry.sequence
        || local_after.hash != entry.entry_hash
    {
        return Err(CustodyCoverageError::IncompleteCoverage("journal-head"));
    }
    Ok(coverage)
}

fn check_snapshot_shape<A: RecoveryManifestAuthenticator + ?Sized>(
    snapshot: &SealedSnapshot,
    expected_scope: &[u8; 48],
    auth: &A,
) -> Result<(), CustodyCoverageError> {
    let bytes = snapshot.manifest.canonical_bytes();
    if crate::recovery::SnapshotManifest::decode(&bytes)? != snapshot.manifest
        || &snapshot.manifest.scope != expected_scope
    {
        return Err(RecoveryError::ScopeMismatch.into());
    }
    if snapshot.ciphertext.is_empty()
        || snapshot.ciphertext.len() > crate::recovery::MAX_RECOVERY_BYTES
        || u64::try_from(snapshot.ciphertext.len()).ok() != Some(snapshot.manifest.ciphertext_len)
        || sha384(&snapshot.ciphertext) != snapshot.manifest.ciphertext_digest
    {
        return Err(RecoveryError::CorruptManifest.into());
    }
    if snapshot.signature.is_empty()
        || snapshot.signature.len() > MAX_COVERAGE_SIGNATURE_BYTES
        || !auth.verify(expected_scope, &bytes, &snapshot.signature)
    {
        return Err(RecoveryError::InvalidSignature.into());
    }
    Ok(())
}

/// Covers one sealed snapshot in independent custody and binds it to the exact current journal head.
///
/// The arguments are independent ports and are deliberately not grouped into a
/// service-level context object owned by this lower-level crate.
///
/// A snapshot at a stale or mismatched head is not current recovery coverage and
/// returns no receipt. The plaintext is not opened here: ciphertext shape,
/// manifest signature, key availability, exact independent reread and journal-head
/// equality are the coverage properties needed before the snapshot may be used as
/// a recovery anchor. Exact copies already present after a crash or retry are
/// reread without being rewritten.
#[allow(clippy::too_many_arguments)]
pub fn cover_snapshot_before_ack<
    S: RecoveryStore + ?Sized,
    C: CoverageCustodian + ?Sized,
    M: RecoveryManifestAuthenticator + ?Sized,
    F: SafetyFloorAuthenticator + ?Sized,
    K: RecoveryKeyCustody + ?Sized,
    V: CoverageReceiptVerifier + ?Sized,
>(
    store: &mut S,
    custodian: &C,
    manifest_authenticator: &M,
    floor_authenticator: &F,
    keys: &K,
    receipt_verifier: &V,
    separation: &CustodyOperatorSeparation,
    snapshot: &SealedSnapshot,
) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
    separation.check()?;
    let scope = snapshot.manifest.scope;
    let snapshot_id = snapshot.manifest.id();
    check_snapshot_shape(snapshot, &scope, manifest_authenticator)?;
    check_key_available(keys, &scope, snapshot.manifest.key_version)?;

    let local_head = store.recovery_journal_head()?;
    let independent_head = custodian.journal_head(&scope)?;
    if local_head != independent_head
        || local_head.sequence != snapshot.manifest.sequence
        || local_head.hash != snapshot.manifest.journal_head
    {
        return Err(CustodyCoverageError::IncompleteCoverage("snapshot-head"));
    }

    let local_before = store.load_recovery_snapshot(&snapshot_id)?;
    let local_missing = match local_before {
        None => true,
        Some(existing) if existing == *snapshot => false,
        Some(_) => return Err(RecoveryError::CorruptManifest.into()),
    };
    match custodian.read_snapshot(&scope, &snapshot_id)? {
        None => {
            let _write_receipt = custodian.store_snapshot(snapshot)?;
        }
        Some(existing) if existing == *snapshot => {}
        Some(_) => return Err(RecoveryError::CorruptManifest.into()),
    }
    let remote = custodian.read_snapshot(&scope, &snapshot_id)?;
    if remote.as_ref() != Some(snapshot) {
        return Err(CustodyCoverageError::IncompleteCoverage("snapshot-reread"));
    }

    let required = authenticated_required_floors(custodian, &scope, floor_authenticator)?;
    let required_floors = required.floors();
    compare_safety_floors(snapshot.manifest.floors, required)?;

    let statement = CoverageStatement {
        scope,
        artifact: CoverageArtifact::Snapshot,
        sequence: snapshot.manifest.sequence,
        journal_head: snapshot.manifest.journal_head,
        key_version: snapshot.manifest.key_version,
        snapshot_id,
        covered_floors: snapshot.manifest.floors,
        required_floors,
        separation_digest: separation.digest(),
        backup_custodian: separation.backup_custodian().operator,
    };
    let coverage = attested_receipt(custodian, receipt_verifier, statement)?;

    if local_missing {
        let stored_id = store.store_recovery_snapshot(snapshot, &coverage.attestation)?;
        if stored_id != snapshot_id {
            return Err(CustodyCoverageError::IncompleteCoverage("snapshot-store"));
        }
    }
    let local_reread = store.load_recovery_snapshot(&snapshot_id)?;
    if local_reread.as_ref() != Some(snapshot) {
        return Err(CustodyCoverageError::IncompleteCoverage(
            "snapshot-local-reread",
        ));
    }
    Ok(coverage)
}

#[cfg(test)]
mod tests {
    use super::*;
    use aws_lc_rs::aead::{Aad, Nonce, RandomizedNonceKey, AES_256_GCM};
    use std::cell::{Cell, RefCell};
    use std::collections::{BTreeMap, HashMap};

    use crate::recovery::{
        quarantine_restore, recovery_genesis, rotate_scoped_key, PendingWorkReconciler,
        QuarantineRestoreReceipt, ReconciliationEvidence, RestoreAccessControl, SignedSafetyFloors,
        WrappedRecoveryKey,
    };

    fn scope(seed: u8) -> [u8; 48] {
        [seed; 48]
    }

    fn floor(revision: u64, seed: u8) -> crate::recovery::SafetyFloor {
        crate::recovery::SafetyFloor {
            revision,
            digest: sha384(&[seed, revision as u8]),
        }
    }

    fn floors(revision: u64) -> SafetyFloors {
        SafetyFloors {
            policy: floor(revision, 1),
            roster: floor(revision, 2),
            publication: floor(revision, 3),
            writer_fence: floor(revision, 4),
            deletion: floor(revision, 5),
            revocation: floor(revision, 6),
            cancellation: floor(revision, 7),
        }
    }

    fn operator(seed: u8) -> CustodyOperator {
        CustodyOperator {
            operator: [seed; 16],
            administration_domain: [seed + 10; 16],
            access_domain: [seed + 20; 16],
            failure_domain: [seed + 30; 16],
        }
    }

    fn separation() -> CustodyOperatorSeparation {
        CustodyOperatorSeparation::new(
            operator(1),
            operator(2),
            operator(3),
            operator(4),
            operator(5),
            operator(6),
        )
        .unwrap()
    }

    struct ScopedKeys {
        active: RefCell<u64>,
        revoked: RefCell<Vec<u64>>,
        keys: HashMap<([u8; 48], u64), [u8; 32]>,
    }

    impl ScopedKeys {
        fn new(scope: [u8; 48]) -> Self {
            Self {
                active: RefCell::new(1),
                revoked: RefCell::new(Vec::new()),
                keys: HashMap::from([((scope, 1), [7; 32]), ((scope, 2), [8; 32])]),
            }
        }

        fn revoke(&self, version: u64) {
            self.revoked.borrow_mut().push(version);
        }

        fn available_for(&self, scope: &[u8; 48], version: u64) -> Option<&[u8; 32]> {
            if self.revoked.borrow().contains(&version) {
                None
            } else {
                self.keys.get(&(*scope, version))
            }
        }
    }

    impl RecoveryKeyCustody for ScopedKeys {
        fn active_key_version(&self, _scope: &[u8; 48]) -> Result<u64, RecoveryError> {
            Ok(*self.active.borrow())
        }

        fn key_available(&self, scope: &[u8; 48], version: u64) -> bool {
            self.available_for(scope, version).is_some()
        }

        fn encrypt(
            &self,
            scope: &[u8; 48],
            version: u64,
            aad: &[u8],
            plaintext: &[u8],
        ) -> Result<Vec<u8>, RecoveryError> {
            let key_bytes = self
                .available_for(scope, version)
                .ok_or(RecoveryError::KeyUnavailable)?;
            let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
                .map_err(|_| RecoveryError::ProviderUnavailable)?;
            let mut in_out = plaintext.to_vec();
            let nonce = key
                .seal_in_place_append_tag(Aad::from(aad), &mut in_out)
                .map_err(|_| RecoveryError::ProviderUnavailable)?;
            let mut out = nonce.as_ref().to_vec();
            out.extend_from_slice(&in_out);
            Ok(out)
        }

        fn decrypt(
            &self,
            scope: &[u8; 48],
            version: u64,
            aad: &[u8],
            ciphertext: &[u8],
        ) -> Result<Vec<u8>, RecoveryError> {
            if ciphertext.len() <= 12 + AES_256_GCM.tag_len() {
                return Err(RecoveryError::Malformed("aead ciphertext"));
            }
            let key_bytes = self
                .available_for(scope, version)
                .ok_or(RecoveryError::KeyUnavailable)?;
            let key = RandomizedNonceKey::new(&AES_256_GCM, key_bytes)
                .map_err(|_| RecoveryError::ProviderUnavailable)?;
            let nonce = Nonce::try_assume_unique_for_key(&ciphertext[..12])
                .map_err(|_| RecoveryError::Malformed("aead nonce"))?;
            let mut in_out = ciphertext[12..].to_vec();
            let opened = key
                .open_in_place(nonce, Aad::from(aad), &mut in_out)
                .map_err(|_| RecoveryError::KeyUnavailable)?;
            Ok(opened.to_vec())
        }

        fn rotate_key(
            &self,
            scope: &[u8; 48],
            previous_version: u64,
            next_version: u64,
        ) -> Result<WrappedRecoveryKey, RecoveryError> {
            if previous_version != *self.active.borrow()
                || next_version != previous_version + 1
                || !self.key_available(scope, previous_version)
            {
                return Err(RecoveryError::KeyUnavailable);
            }
            *self.active.borrow_mut() = next_version;
            Ok(WrappedRecoveryKey {
                scope: *scope,
                previous_version,
                version: next_version,
                wrapped_key: sha384(b"wrapped").to_vec(),
                custody_receipt: b"rewrap-receipt".to_vec(),
            })
        }
    }

    struct TestManifestAuth;

    impl RecoveryManifestAuthenticator for TestManifestAuth {
        fn sign(&self, scope: &[u8; 48], manifest: &[u8]) -> Result<Vec<u8>, RecoveryError> {
            let mut bytes = b"manifest-auth".to_vec();
            bytes.extend_from_slice(scope);
            bytes.extend_from_slice(manifest);
            Ok(sha384(&bytes).to_vec())
        }

        fn verify(&self, scope: &[u8; 48], manifest: &[u8], signature: &[u8]) -> bool {
            self.sign(scope, manifest)
                .map(|value| value == signature)
                .unwrap_or(false)
        }
    }

    struct TestFloorAuth;

    impl SafetyFloorAuthenticator for TestFloorAuth {
        fn verify(&self, signing_bytes: &[u8], signature: &[u8]) -> bool {
            let mut bytes = b"floor-auth".to_vec();
            bytes.extend_from_slice(signing_bytes);
            sha384(&bytes).as_slice() == signature
        }
    }

    fn sign_floors(scope: [u8; 48], floors: SafetyFloors) -> SignedSafetyFloors {
        let mut statement = SignedSafetyFloors {
            scope,
            floors,
            signature: Vec::new(),
        };
        let mut bytes = b"floor-auth".to_vec();
        bytes.extend_from_slice(&statement.signing_bytes());
        statement.signature = sha384(&bytes).to_vec();
        statement
    }

    struct TestCoverageVerifier;

    impl CoverageReceiptVerifier for TestCoverageVerifier {
        fn verify_coverage_receipt(&self, statement: &[u8], receipt: &[u8]) -> bool {
            let mut bytes = b"coverage-auth".to_vec();
            bytes.extend_from_slice(statement);
            sha384(&bytes).as_slice() == receipt
        }
    }

    #[derive(Default)]
    struct MemoryCoverageCustodian {
        snapshots: RefCell<HashMap<[u8; 48], SealedSnapshot>>,
        entries: RefCell<BTreeMap<u64, SealedJournalEntry>>,
        head: RefCell<Option<RecoveryJournalHead>>,
        floors: RefCell<Option<SignedSafetyFloors>>,
        fail_attestation: RefCell<bool>,
        snapshot_writes: Cell<usize>,
        journal_writes: Cell<usize>,
    }

    impl MemoryCoverageCustodian {
        fn set_floors(&self, scope: [u8; 48], floors: SafetyFloors) {
            *self.floors.borrow_mut() = Some(sign_floors(scope, floors));
        }
    }

    impl IndependentRecoveryCustodian for MemoryCoverageCustodian {
        fn store_snapshot(
            &self,
            snapshot: &SealedSnapshot,
        ) -> Result<CustodyReceipt, RecoveryError> {
            self.snapshot_writes.set(self.snapshot_writes.get() + 1);
            self.snapshots
                .borrow_mut()
                .insert(snapshot.manifest.id(), snapshot.clone());
            CustodyReceipt::new(b"snapshot-custody".to_vec())
        }

        fn read_snapshot(
            &self,
            scope: &[u8; 48],
            snapshot_id: &[u8; 48],
        ) -> Result<Option<SealedSnapshot>, RecoveryError> {
            let snapshot = self.snapshots.borrow().get(snapshot_id).cloned();
            if snapshot
                .as_ref()
                .is_some_and(|snapshot| &snapshot.manifest.scope != scope)
            {
                return Err(RecoveryError::ScopeMismatch);
            }
            Ok(snapshot)
        }

        fn store_journal_entry(
            &self,
            entry: &SealedJournalEntry,
        ) -> Result<CustodyReceipt, RecoveryError> {
            self.journal_writes.set(self.journal_writes.get() + 1);
            let current = (*self.head.borrow()).unwrap_or(RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(&entry.scope),
            });
            if entry.sequence <= current.sequence {
                if self.entries.borrow().get(&entry.sequence) == Some(entry)
                    && current.sequence == entry.sequence
                    && current.hash == entry.entry_hash
                {
                    return CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes());
                }
                return Err(RecoveryError::JournalConflict {
                    sequence: entry.sequence,
                });
            }
            let expected = current.sequence + 1;
            if entry.sequence != expected {
                return Err(RecoveryError::JournalGap {
                    expected,
                    actual: entry.sequence,
                });
            }
            if entry.previous_hash != current.hash {
                return Err(RecoveryError::JournalConflict {
                    sequence: entry.sequence,
                });
            }
            self.entries
                .borrow_mut()
                .insert(entry.sequence, entry.clone());
            *self.head.borrow_mut() = Some(RecoveryJournalHead {
                sequence: entry.sequence,
                hash: entry.entry_hash,
            });
            CustodyReceipt::new(format!("journal-{}", entry.sequence).into_bytes())
        }

        fn read_journal(
            &self,
            scope: &[u8; 48],
            first: u64,
            last: u64,
        ) -> Result<Vec<SealedJournalEntry>, RecoveryError> {
            let entries = self
                .entries
                .borrow()
                .range(first..=last)
                .map(|(_, entry)| entry.clone())
                .collect::<Vec<_>>();
            if entries.iter().any(|entry| &entry.scope != scope) {
                return Err(RecoveryError::ScopeMismatch);
            }
            Ok(entries)
        }

        fn journal_head(&self, scope: &[u8; 48]) -> Result<RecoveryJournalHead, RecoveryError> {
            Ok((*self.head.borrow()).unwrap_or(RecoveryJournalHead {
                sequence: 0,
                hash: recovery_genesis(scope),
            }))
        }

        fn safety_floors(&self, scope: &[u8; 48]) -> Result<SignedSafetyFloors, RecoveryError> {
            let statement = self
                .floors
                .borrow()
                .clone()
                .ok_or(RecoveryError::CustodyUnavailable)?;
            if &statement.scope != scope {
                return Err(RecoveryError::ScopeMismatch);
            }
            Ok(statement)
        }
    }

    impl CoverageCustodian for MemoryCoverageCustodian {
        fn attest_coverage(
            &self,
            statement: &CoverageStatement,
        ) -> Result<CustodyReceipt, RecoveryError> {
            if *self.fail_attestation.borrow() {
                return Err(RecoveryError::CustodyUnavailable);
            }
            let mut bytes = b"coverage-auth".to_vec();
            bytes.extend_from_slice(&statement.canonical_bytes());
            CustodyReceipt::new(sha384(&bytes).to_vec())
        }
    }

    struct MemoryStore {
        scope: [u8; 48],
        head: RecoveryJournalHead,
        entries: BTreeMap<u64, SealedJournalEntry>,
        snapshots: HashMap<[u8; 48], SealedSnapshot>,
        key_versions: BTreeMap<u64, WrappedRecoveryKey>,
    }

    impl MemoryStore {
        fn new(scope: [u8; 48]) -> Self {
            Self {
                scope,
                head: RecoveryJournalHead {
                    sequence: 0,
                    hash: recovery_genesis(&scope),
                },
                entries: BTreeMap::new(),
                snapshots: HashMap::new(),
                key_versions: BTreeMap::new(),
            }
        }
    }

    impl RecoveryStore for MemoryStore {
        fn recovery_journal_head(&mut self) -> Result<RecoveryJournalHead, StorageFailure> {
            Ok(self.head)
        }

        fn append_recovery_journal(
            &mut self,
            entry: &SealedJournalEntry,
            _receipt: &CustodyReceipt,
        ) -> Result<RecoveryJournalHead, StorageFailure> {
            if entry.scope != self.scope {
                return Err(StorageFailure::PermissionDenied);
            }
            if entry.sequence == self.head.sequence
                && entry.entry_hash == self.head.hash
                && self.entries.get(&entry.sequence) == Some(entry)
            {
                return Ok(self.head);
            }
            if entry.sequence != self.head.sequence + 1 || entry.previous_hash != self.head.hash {
                return Err(StorageFailure::GenerationMismatch {
                    expected: self.head.sequence + 1,
                    actual: entry.sequence,
                });
            }
            self.entries.insert(entry.sequence, entry.clone());
            self.head = RecoveryJournalHead {
                sequence: entry.sequence,
                hash: entry.entry_hash,
            };
            Ok(self.head)
        }

        fn store_recovery_snapshot(
            &mut self,
            snapshot: &SealedSnapshot,
            _receipt: &CustodyReceipt,
        ) -> Result<[u8; 48], StorageFailure> {
            if snapshot.manifest.scope != self.scope
                || snapshot.manifest.sequence != self.head.sequence
                || snapshot.manifest.journal_head != self.head.hash
            {
                return Err(StorageFailure::Corrupted);
            }
            let id = snapshot.manifest.id();
            self.snapshots.insert(id, snapshot.clone());
            Ok(id)
        }

        fn load_recovery_snapshot(
            &mut self,
            snapshot_id: &[u8; 48],
        ) -> Result<Option<SealedSnapshot>, StorageFailure> {
            Ok(self.snapshots.get(snapshot_id).cloned())
        }

        fn read_recovery_journal(
            &mut self,
            first: u64,
            last: u64,
        ) -> Result<Vec<SealedJournalEntry>, StorageFailure> {
            Ok(self
                .entries
                .range(first..=last)
                .map(|(_, entry)| entry.clone())
                .collect())
        }

        fn record_recovery_key_rotation(
            &mut self,
            key: &WrappedRecoveryKey,
        ) -> Result<(), StorageFailure> {
            if key.scope != self.scope {
                return Err(StorageFailure::PermissionDenied);
            }
            self.key_versions.insert(key.version, key.clone());
            Ok(())
        }

        fn begin_quarantine_restore(
            &mut self,
            _restore_id: &[u8],
            _snapshot_id: &[u8; 48],
        ) -> Result<u64, StorageFailure> {
            Ok(1)
        }

        fn mark_quarantine_restore_checked(
            &mut self,
            _ready: &crate::recovery::ReadyRestore,
        ) -> Result<(), StorageFailure> {
            Ok(())
        }
    }

    struct Fixture {
        scope: [u8; 48],
        keys: ScopedKeys,
        manifest_auth: TestManifestAuth,
        floor_auth: TestFloorAuth,
        coverage_auth: TestCoverageVerifier,
        separation: CustodyOperatorSeparation,
        store: MemoryStore,
        custodian: MemoryCoverageCustodian,
    }

    impl Fixture {
        fn new() -> Self {
            let scope = scope(1);
            Self {
                scope,
                keys: ScopedKeys::new(scope),
                manifest_auth: TestManifestAuth,
                floor_auth: TestFloorAuth,
                coverage_auth: TestCoverageVerifier,
                separation: separation(),
                store: MemoryStore::new(scope),
                custodian: MemoryCoverageCustodian::default(),
            }
        }

        fn set_floors(&self, revision: u64) {
            self.custodian.set_floors(self.scope, floors(revision));
        }

        fn entry(&self, sequence: u64, previous: [u8; 48], key_version: u64) -> SealedJournalEntry {
            SealedJournalEntry::seal(
                self.scope,
                sequence,
                previous,
                key_version,
                floors(sequence),
                format!("committed-{sequence}").as_bytes(),
                &self.keys,
            )
            .unwrap()
        }

        fn cover_entry(
            &mut self,
            entry: &SealedJournalEntry,
        ) -> Result<CustodyCoverageReceipt, CustodyCoverageError> {
            cover_journal_entry_before_ack(
                &mut self.store,
                &self.custodian,
                &self.floor_auth,
                &self.keys,
                &self.coverage_auth,
                &self.separation,
                entry,
            )
        }

        fn commit_one(&mut self) -> (SealedJournalEntry, CustodyCoverageReceipt) {
            self.set_floors(1);
            let entry = self.entry(1, recovery_genesis(&self.scope), 1);
            let coverage = self.cover_entry(&entry).expect("cover first entry");
            (entry, coverage)
        }
    }

    #[test]
    fn m8_custody_journal_coverage_binds_acknowledgement_to_exact_ordered_prefix() {
        let mut fixture = Fixture::new();
        let (entry, coverage) = fixture.commit_one();
        assert_eq!(
            coverage.statement().artifact,
            CoverageArtifact::JournalEntry
        );
        assert_eq!(coverage.statement().sequence, 1);
        assert_eq!(coverage.statement().journal_head, entry.entry_hash);
        assert_eq!(
            coverage.statement().separation_digest,
            fixture.separation.digest()
        );
        assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);

        let pending = PendingCustodyAcknowledgement::new(fixture.scope, 1, entry.entry_hash);
        let acknowledgement = pending.acknowledge(&coverage).unwrap();
        assert_eq!(acknowledgement.sequence(), 1);
        assert_eq!(acknowledgement.journal_head(), &entry.entry_hash);
        assert_eq!(acknowledgement.coverage_digest(), &coverage.digest());

        let foreign_pending = PendingCustodyAcknowledgement::new(scope(2), 1, entry.entry_hash);
        assert_eq!(
            foreign_pending.acknowledge(&coverage),
            Err(CustodyCoverageError::IncompleteCoverage(
                "acknowledgement-binding"
            ))
        );
    }

    #[test]
    fn m8_custody_exact_retry_rereads_without_duplicate_journal_effect() {
        let mut fixture = Fixture::new();
        let (entry, first_coverage) = fixture.commit_one();
        let second_coverage = fixture.cover_entry(&entry).expect("exact retry coverage");
        assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);
        assert_eq!(
            fixture
                .custodian
                .journal_head(&fixture.scope)
                .unwrap()
                .sequence,
            1
        );
        assert_eq!(second_coverage.statement().journal_head, entry.entry_hash);
        assert_eq!(second_coverage.digest(), first_coverage.digest());
        assert_eq!(fixture.custodian.journal_writes.get(), 1);

        let pending = PendingCustodyAcknowledgement::new(fixture.scope, 1, entry.entry_hash);
        assert!(pending.acknowledge(&second_coverage).is_ok());
    }

    #[test]
    fn m8_custody_independent_copy_crash_reconciles_exactly_once() {
        let mut fixture = Fixture::new();
        fixture.set_floors(1);
        let entry = fixture.entry(1, recovery_genesis(&fixture.scope), 1);
        fixture
            .custodian
            .store_journal_entry(&entry)
            .expect("simulated independent write before crash");
        let writes_before = fixture.custodian.journal_writes.get();
        let coverage = fixture
            .cover_entry(&entry)
            .expect("reconcile exact independent copy");
        assert_eq!(fixture.custodian.journal_writes.get(), writes_before);
        assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);
        assert_eq!(coverage.statement().sequence, 1);
    }

    #[test]
    fn m8_custody_operator_separation_requires_distinct_roles_and_domains() {
        let zero = CustodyOperator {
            operator: [0; 16],
            administration_domain: [10; 16],
            access_domain: [20; 16],
            failure_domain: [30; 16],
        };
        assert!(matches!(
            CustodyOperatorSeparation::new(
                zero,
                operator(2),
                operator(3),
                operator(4),
                operator(5),
                operator(6)
            ),
            Err(CustodyCoverageError::OperatorSeparation("signer"))
        ));
        for index in 0..6 {
            let mut roles = [
                operator(1),
                operator(2),
                operator(3),
                operator(4),
                operator(5),
                operator(6),
            ];
            roles[index] = roles[(index + 1) % 6];
            assert!(matches!(
                CustodyOperatorSeparation::new(
                    roles[0], roles[1], roles[2], roles[3], roles[4], roles[5]
                ),
                Err(CustodyCoverageError::OperatorSeparation(_))
            ));
        }

        for domain in 0..3 {
            let mut shared_domain = [
                operator(1),
                operator(2),
                operator(3),
                operator(4),
                operator(5),
                operator(6),
            ];
            match domain {
                0 => {
                    shared_domain[3].administration_domain = shared_domain[0].administration_domain;
                }
                1 => shared_domain[3].access_domain = shared_domain[0].access_domain,
                _ => shared_domain[3].failure_domain = shared_domain[0].failure_domain,
            }
            assert!(matches!(
                CustodyOperatorSeparation::new(
                    shared_domain[0],
                    shared_domain[1],
                    shared_domain[2],
                    shared_domain[3],
                    shared_domain[4],
                    shared_domain[5]
                ),
                Err(CustodyCoverageError::OperatorSeparation(_))
            ));
        }
    }

    #[test]
    fn m8_custody_key_rewrap_covers_new_version_and_old_key_remains_openable() {
        let mut fixture = Fixture::new();
        fixture.commit_one();
        let rotated = rotate_scoped_key(&mut fixture.store, &fixture.keys, &fixture.scope)
            .expect("controlled key rewrap");
        assert_eq!(rotated.previous_version, 1);
        assert_eq!(rotated.version, 2);
        assert!(fixture.store.key_versions.contains_key(&2));

        fixture.set_floors(2);
        let first = fixture.store.entries.get(&1).unwrap().clone();
        let second = fixture.entry(2, first.entry_hash, 2);
        let coverage = fixture
            .cover_entry(&second)
            .expect("cover rotated key entry");
        assert_eq!(coverage.statement().key_version, 2);
        assert_eq!(
            second.open(&fixture.scope, &fixture.keys).unwrap(),
            b"committed-2"
        );
        assert_eq!(
            first.open(&fixture.scope, &fixture.keys).unwrap(),
            b"committed-1"
        );
    }

    #[test]
    fn m8_custody_cross_scope_key_snapshot_journal_and_floor_access_are_denied() {
        let mut fixture = Fixture::new();
        fixture.commit_one();
        let foreign_scope = scope(9);
        let foreign_entry = SealedJournalEntry::seal(
            foreign_scope,
            1,
            recovery_genesis(&foreign_scope),
            1,
            floors(1),
            b"foreign",
            &fixture.keys,
        );
        assert_eq!(
            foreign_entry,
            Err(RecoveryError::KeyUnavailable),
            "key custody must not encrypt for an unenrolled foreign scope"
        );

        let mut wrong_scope_floors = fixture.custodian.floors.borrow().clone().unwrap();
        wrong_scope_floors.scope = foreign_scope;
        wrong_scope_floors.signature = sign_floors(foreign_scope, floors(1)).signature;
        assert_eq!(
            AuthenticatedSafetyFloors::verify(
                &wrong_scope_floors,
                fixture.scope,
                &fixture.floor_auth
            ),
            Err(RecoveryError::ScopeMismatch)
        );

        let wrong_scope_key = WrappedRecoveryKey {
            scope: foreign_scope,
            previous_version: 1,
            version: 2,
            wrapped_key: b"wrapped".to_vec(),
            custody_receipt: b"receipt".to_vec(),
        };
        assert_eq!(
            fixture.store.record_recovery_key_rotation(&wrong_scope_key),
            Err(StorageFailure::PermissionDenied)
        );
    }

    #[test]
    fn m8_custody_gap_reorder_conflict_and_missing_key_yield_no_acknowledgement() {
        let mut fixture = Fixture::new();
        fixture.set_floors(2);
        let genesis = recovery_genesis(&fixture.scope);
        let gap = fixture.entry(2, genesis, 1);
        assert!(matches!(
            fixture.cover_entry(&gap),
            Err(CustodyCoverageError::Recovery(
                RecoveryError::JournalGap { .. }
            ))
        ));
        assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 0);

        let first = fixture.entry(1, genesis, 1);
        fixture.set_floors(1);
        fixture.cover_entry(&first).expect("cover first");
        let mut conflict = first.clone();
        conflict.ciphertext[0] ^= 1;
        conflict.entry_hash = sha384(&conflict.canonical_bytes());
        assert!(matches!(
            fixture.cover_entry(&conflict),
            Err(CustodyCoverageError::Recovery(
                RecoveryError::JournalConflict { .. }
            )) | Err(CustodyCoverageError::Recovery(
                RecoveryError::KeyUnavailable
            ))
        ));

        fixture.keys.revoke(1);
        assert_eq!(
            fixture.cover_entry(&first).unwrap_err(),
            CustodyCoverageError::Recovery(RecoveryError::KeyUnavailable)
        );
        assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 1);
    }

    #[test]
    fn m8_custody_missing_or_stale_independent_floor_never_produces_receipt() {
        let mut fixture = Fixture::new();
        let entry = fixture.entry(1, recovery_genesis(&fixture.scope), 1);
        assert_eq!(
            fixture.cover_entry(&entry).unwrap_err(),
            CustodyCoverageError::Recovery(RecoveryError::CustodyUnavailable)
        );
        assert_eq!(fixture.store.recovery_journal_head().unwrap().sequence, 0);
        assert_eq!(
            fixture
                .custodian
                .journal_head(&fixture.scope)
                .unwrap()
                .sequence,
            1
        );

        let mut required = floors(1);
        required.revocation = floor(2, 6);
        fixture.custodian.set_floors(fixture.scope, required);
        assert_eq!(
            fixture.cover_entry(&entry).unwrap_err(),
            CustodyCoverageError::Recovery(RecoveryError::SafetyFloorNotCovered("revocation"))
        );

        fixture.set_floors(1);
        assert!(fixture.cover_entry(&entry).is_ok());
    }

    #[test]
    fn m8_custody_invalid_coverage_attestation_is_not_acknowledgement() {
        let mut fixture = Fixture::new();
        fixture.set_floors(1);
        let entry = fixture.entry(1, recovery_genesis(&fixture.scope), 1);
        *fixture.custodian.fail_attestation.borrow_mut() = true;
        assert_eq!(
            fixture.cover_entry(&entry).unwrap_err(),
            CustodyCoverageError::Recovery(RecoveryError::CustodyUnavailable)
        );
        *fixture.custodian.fail_attestation.borrow_mut() = false;
        let coverage = fixture
            .cover_entry(&entry)
            .expect("fresh coverage after repair");
        let pending = PendingCustodyAcknowledgement::new(fixture.scope, 1, entry.entry_hash);
        assert!(pending.acknowledge(&coverage).is_ok());
    }

    #[test]
    fn m8_custody_snapshot_receipt_binds_manifest_current_head_key_and_floors() {
        let mut fixture = Fixture::new();
        let (entry, _) = fixture.commit_one();
        fixture.set_floors(1);
        let snapshot = SealedSnapshot::seal(
            fixture.scope,
            1,
            entry.entry_hash,
            1,
            floors(1),
            b"snapshot-state",
            &fixture.keys,
            &fixture.manifest_auth,
        )
        .unwrap();
        let coverage = cover_snapshot_before_ack(
            &mut fixture.store,
            &fixture.custodian,
            &fixture.manifest_auth,
            &fixture.floor_auth,
            &fixture.keys,
            &fixture.coverage_auth,
            &fixture.separation,
            &snapshot,
        )
        .expect("snapshot coverage");
        assert_eq!(coverage.statement().artifact, CoverageArtifact::Snapshot);
        assert_eq!(coverage.statement().snapshot_id, snapshot.manifest.id());
        assert_eq!(coverage.statement().journal_head, entry.entry_hash);
        let retry = cover_snapshot_before_ack(
            &mut fixture.store,
            &fixture.custodian,
            &fixture.manifest_auth,
            &fixture.floor_auth,
            &fixture.keys,
            &fixture.coverage_auth,
            &fixture.separation,
            &snapshot,
        )
        .expect("exact snapshot retry coverage");
        assert_eq!(retry.digest(), coverage.digest());
        assert_eq!(fixture.custodian.snapshot_writes.get(), 1);
        assert_eq!(
            snapshot
                .open(&fixture.scope, &fixture.keys, &fixture.manifest_auth)
                .unwrap(),
            b"snapshot-state"
        );
    }

    #[test]
    fn m8_custody_snapshot_stale_head_corruption_and_missing_key_are_refused() {
        let mut fixture = Fixture::new();
        let (entry, _) = fixture.commit_one();
        fixture.set_floors(1);
        let snapshot = SealedSnapshot::seal(
            fixture.scope,
            1,
            entry.entry_hash,
            1,
            floors(1),
            b"snapshot-state",
            &fixture.keys,
            &fixture.manifest_auth,
        )
        .unwrap();

        let mut corrupt = snapshot.clone();
        corrupt.ciphertext[0] ^= 1;
        assert_eq!(
            cover_snapshot_before_ack(
                &mut fixture.store,
                &fixture.custodian,
                &fixture.manifest_auth,
                &fixture.floor_auth,
                &fixture.keys,
                &fixture.coverage_auth,
                &fixture.separation,
                &corrupt,
            )
            .unwrap_err(),
            CustodyCoverageError::Recovery(RecoveryError::CorruptManifest)
        );

        fixture.keys.revoke(1);
        assert_eq!(
            cover_snapshot_before_ack(
                &mut fixture.store,
                &fixture.custodian,
                &fixture.manifest_auth,
                &fixture.floor_auth,
                &fixture.keys,
                &fixture.coverage_auth,
                &fixture.separation,
                &snapshot,
            )
            .unwrap_err(),
            CustodyCoverageError::Recovery(RecoveryError::KeyUnavailable)
        );
    }

    #[test]
    fn m8_custody_receipt_for_prior_sequence_cannot_acknowledge_new_effect() {
        let mut fixture = Fixture::new();
        let (first, first_coverage) = fixture.commit_one();
        fixture.set_floors(2);
        let second = fixture.entry(2, first.entry_hash, 1);
        let second_pending =
            PendingCustodyAcknowledgement::new(fixture.scope, 2, second.entry_hash);
        assert_eq!(
            second_pending.acknowledge(&first_coverage),
            Err(CustodyCoverageError::IncompleteCoverage(
                "acknowledgement-binding"
            ))
        );

        let second_coverage = fixture.cover_entry(&second).expect("cover second");
        let second_pending =
            PendingCustodyAcknowledgement::new(fixture.scope, 2, second.entry_hash);
        assert!(second_pending.acknowledge(&second_coverage).is_ok());
    }

    #[test]
    fn m8_custody_zero_plaintext_or_private_key_material_in_coverage_evidence() {
        let mut fixture = Fixture::new();
        let (_, coverage) = fixture.commit_one();
        let canonical = coverage.statement().canonical_bytes();
        for secret in [b"committed-1".as_slice(), &[7; 32], &[8; 32]] {
            assert!(!canonical
                .windows(secret.len())
                .any(|window| window == secret));
            assert!(!coverage
                .attestation()
                .windows(secret.len())
                .any(|window| window == secret));
        }
    }

    struct TestAccess(bool);

    impl RestoreAccessControl for TestAccess {
        fn restore_allowed(&self, scope: &[u8; 48], restore_id: &[u8]) -> bool {
            let _ = scope;
            self.0 && restore_id == b"m8-restore-1"
        }
    }

    #[derive(Debug, Default)]
    struct TestReconciler {
        journal_records: Vec<Vec<u8>>,
    }

    impl PendingWorkReconciler for TestReconciler {
        fn reconcile_pending_work(
            &mut self,
            scope: &[u8; 48],
            snapshot_state: &[u8],
            journal_records: &[Vec<u8>],
        ) -> Result<ReconciliationEvidence, RecoveryError> {
            if scope != &[1; 48] || snapshot_state != b"snapshot-state" {
                return Err(RecoveryError::ScopeMismatch);
            }
            self.journal_records = journal_records.to_vec();
            let mut state = snapshot_state.to_vec();
            for record in journal_records {
                state.extend_from_slice(record);
            }
            Ok(ReconciliationEvidence {
                acknowledged_subjects: journal_records.len() as u64,
                pending_intents: 1,
                reconciled_pending: 1,
                state_digest: sha384(&state),
            })
        }
    }

    fn prepare_restore_fixture() -> (Fixture, SealedSnapshot) {
        let mut fixture = Fixture::new();
        let (first, _) = fixture.commit_one();
        fixture.set_floors(1);
        let snapshot = SealedSnapshot::seal(
            fixture.scope,
            1,
            first.entry_hash,
            1,
            floors(1),
            b"snapshot-state",
            &fixture.keys,
            &fixture.manifest_auth,
        )
        .unwrap();
        cover_snapshot_before_ack(
            &mut fixture.store,
            &fixture.custodian,
            &fixture.manifest_auth,
            &fixture.floor_auth,
            &fixture.keys,
            &fixture.coverage_auth,
            &fixture.separation,
            &snapshot,
        )
        .expect("cover restore snapshot");
        fixture.set_floors(2);
        let second = fixture.entry(2, first.entry_hash, 1);
        fixture
            .cover_entry(&second)
            .expect("cover post-snapshot entry");
        (fixture, snapshot)
    }

    fn run_restore(
        fixture: &mut Fixture,
        snapshot: &SealedSnapshot,
        access: TestAccess,
    ) -> Result<(QuarantineRestoreReceipt, TestReconciler), RecoveryError> {
        let mut reconciler = TestReconciler::default();
        let result = quarantine_restore(
            &fixture.scope,
            b"m8-restore-1",
            &snapshot.manifest.id(),
            &mut fixture.store,
            &fixture.keys,
            &fixture.manifest_auth,
            &fixture.custodian,
            &fixture.floor_auth,
            &access,
            &mut reconciler,
        );
        result.map(|receipt| (receipt, reconciler))
    }

    #[test]
    fn m8_custody_quarantined_restore_replays_independent_snapshot_and_ordered_journal() {
        let (mut fixture, snapshot) = prepare_restore_fixture();
        let (receipt, reconciler) =
            run_restore(&mut fixture, &snapshot, TestAccess(true)).expect("quarantine restore");
        assert_eq!(receipt.sequence, 2);
        assert_eq!(receipt.key_version, 1);
        assert_eq!(receipt.acknowledged_subjects, 1);
        assert_eq!(receipt.pending_intents, 1);
        assert_eq!(receipt.reconciled_pending, 1);
        assert_eq!(reconciler.journal_records, vec![b"committed-2".to_vec()]);
        assert_ne!(receipt.evidence_digest, [0; 48]);
    }

    #[test]
    fn m8_custody_corrupt_gapped_stale_inaccessible_or_keyless_restore_never_readies() {
        let (mut corrupt_fixture, corrupt_snapshot) = prepare_restore_fixture();
        let snapshot_id = corrupt_snapshot.manifest.id();
        corrupt_fixture
            .custodian
            .snapshots
            .borrow_mut()
            .get_mut(&snapshot_id)
            .unwrap()
            .ciphertext[0] ^= 1;
        assert_eq!(
            run_restore(&mut corrupt_fixture, &corrupt_snapshot, TestAccess(true)).unwrap_err(),
            RecoveryError::CorruptManifest
        );

        let (mut gapped_fixture, gapped_snapshot) = prepare_restore_fixture();
        gapped_fixture.store.entries.remove(&2);
        gapped_fixture.custodian.entries.borrow_mut().remove(&2);
        assert!(matches!(
            run_restore(&mut gapped_fixture, &gapped_snapshot, TestAccess(true)).unwrap_err(),
            RecoveryError::JournalGap {
                expected: 2,
                actual: 1
            }
        ));

        let (mut stale_fixture, stale_snapshot) = prepare_restore_fixture();
        stale_fixture.set_floors(3);
        assert!(matches!(
            run_restore(&mut stale_fixture, &stale_snapshot, TestAccess(true)).unwrap_err(),
            RecoveryError::SafetyFloorNotCovered(_)
        ));

        let (mut inaccessible_fixture, inaccessible_snapshot) = prepare_restore_fixture();
        inaccessible_fixture
            .custodian
            .snapshots
            .borrow_mut()
            .remove(&inaccessible_snapshot.manifest.id());
        assert_eq!(
            run_restore(
                &mut inaccessible_fixture,
                &inaccessible_snapshot,
                TestAccess(true)
            )
            .unwrap_err(),
            RecoveryError::CustodyUnavailable
        );

        let (mut keyless_fixture, keyless_snapshot) = prepare_restore_fixture();
        keyless_fixture.keys.revoke(1);
        assert_eq!(
            run_restore(&mut keyless_fixture, &keyless_snapshot, TestAccess(true)).unwrap_err(),
            RecoveryError::KeyUnavailable
        );
    }

    #[test]
    fn m8_custody_revoked_or_wrong_scope_restore_access_is_denied_before_readiness() {
        let (mut denied_fixture, denied_snapshot) = prepare_restore_fixture();
        assert_eq!(
            run_restore(&mut denied_fixture, &denied_snapshot, TestAccess(false)).unwrap_err(),
            RecoveryError::AccessRevoked
        );

        let (mut wrong_scope_fixture, wrong_scope_snapshot) = prepare_restore_fixture();
        let foreign = scope(9);
        let mut reconciler = TestReconciler::default();
        assert_eq!(
            quarantine_restore(
                &foreign,
                b"m8-restore-1",
                &wrong_scope_snapshot.manifest.id(),
                &mut wrong_scope_fixture.store,
                &wrong_scope_fixture.keys,
                &wrong_scope_fixture.manifest_auth,
                &wrong_scope_fixture.custodian,
                &wrong_scope_fixture.floor_auth,
                &TestAccess(true),
                &mut reconciler,
            ),
            Err(RecoveryError::ScopeMismatch)
        );
    }
}
