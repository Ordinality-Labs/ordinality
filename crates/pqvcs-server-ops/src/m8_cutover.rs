//! M8 readers-first activation, migration checkpoints and writer floors.
//!
//! This module is the M8-2.1 sans-I/O core state machine. It does not replace
//! the cryptographic roster verifier, service admission, storage adapter or a
//! rollout runner. Instead it consumes typed facts those boundaries have
//! already verified and owns the compatibility-unit safety rules that must be
//! atomic across them:
//!
//! * one bounded verification path of at most 64 roster transitions;
//! * checkpoint re-anchoring only after independent authority verification,
//!   overlap replay, explicit installation and retention of the complete old
//!   prefix;
//! * the all-or-none candidate compatibility unit, including its public
//!   descriptor, roster, receipt and state dependencies;
//! * distinct strict and composite/default activation profile pins with no
//!   in-place profile migration;
//! * one bounded readers-first shadow window, with laggard abort and no write
//!   during shadowing;
//! * one compare-and-swap activation commit that installs policy, roster,
//!   cut, generation, history floor and minimum writer generation together;
//! * forward-only recovery and durable fencing of stale writers.
//!
//! The reducer never reads a clock, filesystem, network or process state.
//! Time values, capability reports, readiness evidence, checkpoint authority
//! evidence and authoritative rereads are caller-supplied typed inputs. A
//! successful transition link is migration bookkeeping only; the canonical
//! package must already have been accepted by
//! [`pqvcs_wire::roster_transition::VerifiedRosterEpoch::verify_transition`].
//!
//! The 262,144-byte transition-package ceiling enforced for activation is the
//! proposed M8 candidate-unit ceiling. It is deliberately narrower than the
//! historical standalone decoder ceiling in [`pqvcs_wire::roster_transition`], and
//! this module never widens that older decoder contract.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use aws_lc_rs::digest;

use crate::protected_proof::EvidenceKind;
use pqvcs_server_foundation::config::Profile;
use pqvcs_server_foundation::rec_codec::HashAlg;
use pqvcs_server_foundation::wire::{ALG_COMPOSITE_RFC, ALG_STRICT};
use pqvcs_wire::roster_transition::{
    RosterEpochScope, RosterPolicyPin, RosterQuorumShape, RosterTransitionCut,
    SignedTransitionPackage, MAX_TRANSITIONS_PER_PATH, MAX_TRANSITION_EVIDENCE_BYTES,
    MAX_TRANSITION_TARGET_BYTES,
};
use pqvcs_wire::signer_roster::{Roster, MAX_ORIGIN_BYTES};

/// One qualification shadow window is at most thirty minutes.
pub const M8_SHADOW_WINDOW_MAX_MS: u64 = 1_800_000;
/// Legacy unprotected writer generation used before activation.
pub const LEGACY_WRITER_VERSION: u64 = 1;
/// First protected candidate writer generation.
pub const PROTECTED_WRITER_VERSION: u64 = 2;
/// Proposed M8 candidate-unit complete transition-package ceiling.
pub const M8_UNIT_TRANSITION_PACKAGE_BYTES: usize = 262_144;
/// Maximum active role instances in one rollout inventory.
pub const MAX_ROLLOUT_INVENTORY_INSTANCES: usize = 1024;

const CHECKPOINT_EVIDENCE_MAX_BYTES: usize = MAX_TRANSITION_EVIDENCE_BYTES;

fn sha384(bytes: &[u8]) -> [u8; 48] {
    let digest = digest::digest(&digest::SHA384, bytes);
    let mut out = [0u8; 48];
    out.copy_from_slice(digest.as_ref());
    out
}

fn push_u64(out: &mut Vec<u8>, value: u64) {
    out.extend_from_slice(&value.to_be_bytes());
}

fn push_bytes(out: &mut Vec<u8>, bytes: &[u8]) {
    let len = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    push_u64(out, len);
    out.extend_from_slice(bytes);
}

fn nonzero48(bytes: &[u8; 48]) -> bool {
    bytes.iter().any(|byte| *byte != 0)
}

fn quorum_valid(shape: &RosterQuorumShape) -> bool {
    let n = u64::try_from(shape.operators.len()).unwrap_or(u64::MAX);
    if shape.q == 0 || shape.q > n || shape.f >= shape.q {
        return false;
    }
    shape
        .q
        .checked_mul(2)
        .zip(n.checked_add(shape.f))
        .is_some_and(|(two_q, n_plus_f)| two_q > n_plus_f)
}

/// Exact M8 failure returned by the migration and activation reducer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CutoverError {
    /// Typed input is outside the state-machine shape.
    MalformedInput(&'static str),
    /// A capability identifier is outside the closed compatibility unit.
    UnknownCapability,
    /// A required unit capability is absent from a peer report.
    MissingCapability(CompatibilityCapability),
    /// A peer advertises a capability under the wrong exact format digest.
    CapabilityFormatMismatch(CompatibilityCapability),
    /// A peer attempted independent downgrade negotiation.
    CapabilityDowngradeNegotiation,
    /// A strict/default profile pin or rotation crossed profiles.
    ProfileMismatch(&'static str),
    /// An ordered profile component is absent, reordered or otherwise wrong.
    ProfileComponentMismatch(&'static str),
    /// A required active inventory role or report is absent.
    InventoryIncomplete(&'static str),
    /// A non-reader became ready before all active readers.
    ReadersNotFirst,
    /// Backup and restore capability was not verified before shadowing.
    BackupRestoreUnverified,
    /// Shadow window start, deadline or duration is invalid.
    ShadowWindowInvalid(&'static str),
    /// The pinned shadow window has not started.
    ShadowWindowNotOpen,
    /// The pinned shadow deadline has been reached.
    ShadowWindowExpired,
    /// The same shadow attempt was finalized and cannot be extended by retry.
    ShadowAttemptFinalized,
    /// A protected write was attempted before activation.
    ShadowWriteDenied,
    /// Activation preconditions are not met.
    ActivationNotReady(&'static str),
    /// A pending intent was neither drained nor reconciled.
    PendingIntentUnresolved,
    /// The durable generation changed before the activation compare-and-swap.
    ActivationCasConflict {
        /// Generation expected by the caller.
        expected: u64,
        /// Generation actually present in authoritative state.
        actual: u64,
    },
    /// A new write is below the durable writer floor.
    WriterFloorViolation {
        /// Installed minimum writer generation.
        floor: u64,
        /// Offered writer generation.
        writer: u64,
    },
    /// A queued write was created from durable state before the activation generation.
    StaleWriterGeneration {
        /// Durable activation generation.
        floor_generation: u64,
        /// Source generation carried by the queued write.
        offered_generation: u64,
    },
    /// The target drain fence is active while activation is prepared.
    TargetDrainFence,
    /// A rollback was requested after the activation commit.
    ForwardOnlyRecovery,
    /// An uncertain commit or restore lacked an authoritative reread.
    MissingAuthoritativeReread,
    /// A verification path exceeded the inclusive 64-transition bound.
    TransitionChainBound {
        /// Zero-based index of the first refused transition; always 64 here.
        index: usize,
    },
    /// A transition does not continue the pinned migration path.
    TransitionChainMismatch(&'static str),
    /// A candidate-unit transition package exceeds 262,144 bytes.
    TransitionPackageTooLarge {
        /// Actual package length.
        bytes: usize,
        /// Inclusive candidate-unit ceiling.
        limit: usize,
    },
    /// Checkpoint overlap facts do not match the current verified state.
    CheckpointOverlapMismatch(&'static str),
    /// Independent checkpoint authority evidence did not verify.
    CheckpointAuthorityInvalid,
    /// A re-anchor was attempted without an installed checkpoint.
    CheckpointNotInstalled,
    /// Migration or activation would discard pre-cut verification history.
    HistoryTruncated(&'static str),
    /// Retention claims a private signing key is needed for replay.
    PrivateKeyRetentionRequired,
}

impl CutoverError {
    /// Stable machine-readable refusal code.
    pub fn code(&self) -> &'static str {
        match self {
            Self::MalformedInput(_) => "ERR_M8_CUTOVER_MALFORMED",
            Self::UnknownCapability => "ERR_M8_CAPABILITY_UNKNOWN",
            Self::MissingCapability(_) => "ERR_M8_CAPABILITY_MISSING",
            Self::CapabilityFormatMismatch(_) => "ERR_M8_CAPABILITY_FORMAT",
            Self::CapabilityDowngradeNegotiation => "ERR_M8_CAPABILITY_DOWNGRADE_NEGOTIATION",
            Self::ProfileMismatch(_) => "ERR_M8_PROFILE_MISMATCH",
            Self::ProfileComponentMismatch(_) => "ERR_M8_PROFILE_COMPONENT",
            Self::InventoryIncomplete(_) => "ERR_M8_INVENTORY_INCOMPLETE",
            Self::ReadersNotFirst => "ERR_M8_READERS_NOT_FIRST",
            Self::BackupRestoreUnverified => "ERR_M8_BACKUP_RESTORE_UNVERIFIED",
            Self::ShadowWindowInvalid(_) => "ERR_M8_SHADOW_WINDOW_INVALID",
            Self::ShadowWindowNotOpen => "ERR_M8_SHADOW_WINDOW_NOT_OPEN",
            Self::ShadowWindowExpired => "ERR_M8_SHADOW_WINDOW_EXPIRED",
            Self::ShadowAttemptFinalized => "ERR_M8_SHADOW_ATTEMPT_FINALIZED",
            Self::ShadowWriteDenied => "ERR_M8_SHADOW_WRITE",
            Self::ActivationNotReady(_) => "ERR_M8_ACTIVATION_NOT_READY",
            Self::PendingIntentUnresolved => "ERR_M8_PENDING_INTENT",
            Self::ActivationCasConflict { .. } => "ERR_M8_ACTIVATION_CAS_CONFLICT",
            Self::WriterFloorViolation { .. } => "ERR_M8_WRITER_FLOOR",
            Self::StaleWriterGeneration { .. } => "ERR_M8_STALE_GENERATION",
            Self::TargetDrainFence => "ERR_M8_TARGET_DRAIN_FENCE",
            Self::ForwardOnlyRecovery => "ERR_M8_FORWARD_ONLY",
            Self::MissingAuthoritativeReread => "ERR_M8_AUTHORITATIVE_REREAD_MISSING",
            Self::TransitionChainBound { .. } => "ERR_TRANSITION_CHAIN_BOUND",
            Self::TransitionChainMismatch(_) => "ERR_M8_TRANSITION_CHAIN_MISMATCH",
            Self::TransitionPackageTooLarge { .. } => "ERR_M8_TRANSITION_PACKAGE_BOUND",
            Self::CheckpointOverlapMismatch(_) => "ERR_M8_CHECKPOINT_OVERLAP",
            Self::CheckpointAuthorityInvalid => "ERR_M8_CHECKPOINT_AUTHORITY",
            Self::CheckpointNotInstalled => "ERR_M8_CHECKPOINT_NOT_INSTALLED",
            Self::HistoryTruncated(_) => "ERR_M8_HISTORY_TRUNCATED",
            Self::PrivateKeyRetentionRequired => "ERR_M8_PRIVATE_KEY_RETENTION",
        }
    }
}

impl fmt::Display for CutoverError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.code())
    }
}

impl Error for CutoverError {}

/// One format capability in the proposed all-or-none compatibility unit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CompatibilityCapability {
    /// Inherited canonical witness-roster bootstrap package.
    WitnessRosterBootstrapV1,
    /// Canonical hosted witness request format.
    HostedWitnessRequestV1,
    /// Canonical hosted witness receipt format.
    HostedWitnessReceiptV1,
    /// Candidate hosted policy release format.
    HostedPolicyReleaseV2,
    /// Candidate roster transition format.
    RosterTransitionV1,
    /// Candidate witness state format.
    WitnessStateV2,
    /// Canonical witness-evidence descriptor format.
    WitnessEvidenceV1,
    /// Candidate protected change-proof format.
    ChangeProofV2,
}

impl CompatibilityCapability {
    /// Every required capability in deterministic order.
    pub const ALL: [Self; 8] = [
        Self::WitnessRosterBootstrapV1,
        Self::HostedWitnessRequestV1,
        Self::HostedWitnessReceiptV1,
        Self::HostedPolicyReleaseV2,
        Self::RosterTransitionV1,
        Self::WitnessStateV2,
        Self::WitnessEvidenceV1,
        Self::ChangeProofV2,
    ];

    /// Stable logical capability identifier, without a wire-tag NUL.
    pub const fn wire_id(self) -> &'static [u8] {
        match self {
            Self::WitnessRosterBootstrapV1 => b"witness-roster-bootstrap/v1",
            Self::HostedWitnessRequestV1 => b"hosted-witness/request/v1",
            Self::HostedWitnessReceiptV1 => b"hosted-witness/receipt/v1",
            Self::HostedPolicyReleaseV2 => b"hosted-policy-release/v2",
            Self::RosterTransitionV1 => b"rostertransition/v1",
            Self::WitnessStateV2 => b"witnessstate/v2",
            Self::WitnessEvidenceV1 => b"witnessevidence/v1",
            Self::ChangeProofV2 => b"change-proof/v2",
        }
    }

    /// Parses one exact logical capability identifier.
    pub fn from_wire_id(bytes: &[u8]) -> Result<Self, CutoverError> {
        Self::ALL
            .iter()
            .copied()
            .find(|capability| capability.wire_id() == bytes)
            .ok_or(CutoverError::UnknownCapability)
    }
}

/// Exact new-activation signature profile pin.
///
/// Historical interim composite replay remains a read-only compatibility
/// obligation outside this type. New activation uses the strict algorithm or
/// the RFC composite algorithm and compares component Key_IDs in exact order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfilePin {
    profile: Profile,
    algorithm: Vec<u8>,
    key_ids: Vec<[u8; 48]>,
}

impl ProfilePin {
    /// Validates a new-activation profile pin.
    pub fn new(
        profile: Profile,
        algorithm: impl Into<Vec<u8>>,
        key_ids: Vec<[u8; 48]>,
    ) -> Result<Self, CutoverError> {
        let algorithm = algorithm.into();
        let expected_components = match profile {
            Profile::Strict => {
                if algorithm != ALG_STRICT {
                    return Err(CutoverError::ProfileMismatch("strict-algorithm"));
                }
                1
            }
            Profile::Default => {
                if algorithm != ALG_COMPOSITE_RFC {
                    return Err(CutoverError::ProfileMismatch(
                        "default-rfc-composite-algorithm",
                    ));
                }
                2
            }
        };
        if key_ids.len() != expected_components {
            return Err(CutoverError::ProfileComponentMismatch("component-count"));
        }
        let mut seen = BTreeSet::new();
        for key_id in &key_ids {
            if !nonzero48(key_id) || !seen.insert(*key_id) {
                return Err(CutoverError::ProfileComponentMismatch("component-key-id"));
            }
        }
        Ok(Self {
            profile,
            algorithm,
            key_ids,
        })
    }

    /// Profile discriminant.
    pub const fn profile(&self) -> Profile {
        self.profile
    }

    /// Exact algorithm identifier.
    pub fn algorithm(&self) -> &[u8] {
        &self.algorithm
    }

    /// Exact ordered component Key_IDs.
    pub fn key_ids(&self) -> &[[u8; 48]] {
        &self.key_ids
    }

    fn encode(&self, out: &mut Vec<u8>) {
        push_u64(out, u64::from(matches!(self.profile, Profile::Default)));
        push_bytes(out, &self.algorithm);
        push_u64(out, u64::try_from(self.key_ids.len()).unwrap_or(u64::MAX));
        for key_id in &self.key_ids {
            push_bytes(out, key_id);
        }
    }
}

/// Pins for the complete proposed compatibility unit.
///
/// The unit is all-or-none: there is no negotiated subset, independent
/// downgrade or partial activation path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompatibilityUnitPin {
    profile: ProfilePin,
    format_digests: BTreeMap<CompatibilityCapability, [u8; 48]>,
    unit_digest: [u8; 48],
}

impl CompatibilityUnitPin {
    /// Constructs a unit pin from exactly the eight required nonzero format digests.
    pub fn new(
        profile: ProfilePin,
        entries: &[(CompatibilityCapability, [u8; 48])],
    ) -> Result<Self, CutoverError> {
        if entries.len() != CompatibilityCapability::ALL.len() {
            return Err(CutoverError::MalformedInput("compatibility-unit-length"));
        }
        let mut format_digests = BTreeMap::new();
        for (capability, digest) in entries {
            if !nonzero48(digest) || format_digests.insert(*capability, *digest).is_some() {
                return Err(CutoverError::MalformedInput("compatibility-unit-format"));
            }
        }
        for capability in CompatibilityCapability::ALL {
            if !format_digests.contains_key(&capability) {
                return Err(CutoverError::MissingCapability(capability));
            }
        }
        let mut preimage = b"pqvcs/m8-compatibility-unit-pin/v1\0".to_vec();
        profile.encode(&mut preimage);
        for capability in CompatibilityCapability::ALL {
            push_bytes(&mut preimage, capability.wire_id());
            if let Some(digest) = format_digests.get(&capability) {
                push_bytes(&mut preimage, digest);
            }
        }
        let unit_digest = sha384(&preimage);
        Ok(Self {
            profile,
            format_digests,
            unit_digest,
        })
    }

    /// New-activation profile pin.
    pub const fn profile(&self) -> &ProfilePin {
        &self.profile
    }

    /// Exact pinned digest of one required format.
    pub fn format_digest(&self, capability: CompatibilityCapability) -> Option<&[u8; 48]> {
        self.format_digests.get(&capability)
    }

    /// Domain-separated digest of this complete unit pin.
    pub const fn unit_digest(&self) -> [u8; 48] {
        self.unit_digest
    }
}

/// Active rollout role that must be inventoried before shadowing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PeerRole {
    /// Live reader.
    Reader,
    /// Evidence or proof writer.
    Writer,
    /// Background worker.
    Worker,
    /// Recovery image or restored binary.
    RecoveryImage,
    /// Witness or policy operator.
    Operator,
}

impl PeerRole {
    fn name(self) -> &'static str {
        match self {
            Self::Reader => "reader",
            Self::Writer => "writer",
            Self::Worker => "worker",
            Self::RecoveryImage => "recovery-image",
            Self::Operator => "operator",
        }
    }
}

/// One active role instance in the rollout inventory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct InventoryEntry {
    /// Stable process/instance identifier.
    pub instance: [u8; 16],
    /// Exactly one active role represented by this row.
    pub role: PeerRole,
}

/// Complete active rollout inventory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RolloutInventory {
    entries: BTreeMap<[u8; 16], PeerRole>,
}

impl RolloutInventory {
    /// Validates unique instances and coverage of every active role family.
    pub fn new(entries: Vec<InventoryEntry>) -> Result<Self, CutoverError> {
        if entries.is_empty() || entries.len() > MAX_ROLLOUT_INVENTORY_INSTANCES {
            return Err(CutoverError::InventoryIncomplete("inventory-bound"));
        }
        let mut map = BTreeMap::new();
        let mut seen_roles = BTreeSet::new();
        for entry in entries {
            if map.insert(entry.instance, entry.role).is_some() {
                return Err(CutoverError::InventoryIncomplete("duplicate-instance"));
            }
            seen_roles.insert(entry.role);
        }
        for role in [
            PeerRole::Reader,
            PeerRole::Writer,
            PeerRole::Worker,
            PeerRole::RecoveryImage,
            PeerRole::Operator,
        ] {
            if !seen_roles.contains(&role) {
                return Err(CutoverError::InventoryIncomplete(role.name()));
            }
        }
        Ok(Self { entries: map })
    }

    /// Iterates in deterministic instance order.
    pub fn iter(&self) -> impl Iterator<Item = ([u8; 16], PeerRole)> + '_ {
        self.entries
            .iter()
            .map(|(instance, role)| (*instance, *role))
    }

    /// Role of one instance, if inventoried.
    pub fn role_of(&self, instance: &[u8; 16]) -> Option<PeerRole> {
        self.entries.get(instance).copied()
    }
}

/// Authenticated capability advertisement and readiness sequence for one active
/// instance. The transport or operator-channel boundary must authenticate this
/// report before supplying it; the reducer checks exact pins but not transport identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerCapabilityReport {
    instance: [u8; 16],
    capabilities: BTreeSet<CompatibilityCapability>,
    format_digests: BTreeMap<CompatibilityCapability, [u8; 48]>,
    profile: ProfilePin,
    ready_sequence: u64,
    offers_independent_downgrade: bool,
}

impl PeerCapabilityReport {
    /// Constructs one typed report. Missing capabilities are representable so
    /// activation can refuse a partial peer without mutating durable state.
    pub fn new(
        instance: [u8; 16],
        capabilities: BTreeSet<CompatibilityCapability>,
        format_digests: BTreeMap<CompatibilityCapability, [u8; 48]>,
        profile: ProfilePin,
        ready_sequence: u64,
        offers_independent_downgrade: bool,
    ) -> Result<Self, CutoverError> {
        if ready_sequence == 0 {
            return Err(CutoverError::MalformedInput("readiness-sequence"));
        }
        for (capability, digest) in &format_digests {
            if !nonzero48(digest) || !capabilities.contains(capability) {
                return Err(CutoverError::MalformedInput("capability-format-digest"));
            }
        }
        Ok(Self {
            instance,
            capabilities,
            format_digests,
            profile,
            ready_sequence,
            offers_independent_downgrade,
        })
    }

    /// Inventoried instance identifier.
    pub const fn instance(&self) -> [u8; 16] {
        self.instance
    }

    /// Strictly ordered readiness sequence.
    pub const fn ready_sequence(&self) -> u64 {
        self.ready_sequence
    }

    fn validate_against_unit(
        &self,
        unit: &CompatibilityUnitPin,
        expected_instance: [u8; 16],
    ) -> Result<(), CutoverError> {
        if self.instance != expected_instance {
            return Err(CutoverError::InventoryIncomplete("report-instance"));
        }
        if self.offers_independent_downgrade {
            return Err(CutoverError::CapabilityDowngradeNegotiation);
        }
        for capability in CompatibilityCapability::ALL {
            if !self.capabilities.contains(&capability) {
                return Err(CutoverError::MissingCapability(capability));
            }
            let advertised = self
                .format_digests
                .get(&capability)
                .ok_or(CutoverError::MissingCapability(capability))?;
            if unit.format_digest(capability) != Some(advertised) {
                return Err(CutoverError::CapabilityFormatMismatch(capability));
            }
        }
        if self.profile != *unit.profile() {
            return Err(CutoverError::ProfileMismatch("peer-profile-pin"));
        }
        Ok(())
    }
}

/// Outcome of the shadow/control comparison.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ShadowControlOutcome {
    /// Shadow reads matched the pinned control within the comparison contract.
    Matching,
    /// Shadow reads diverged from the control or the comparison did not complete.
    Divergent,
}

/// Typed shadow/control comparison evidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowControlComparison {
    outcome: ShadowControlOutcome,
    evidence_digest: [u8; 48],
}

impl ShadowControlComparison {
    /// Constructs comparison evidence with a nonzero digest of the compared transcripts.
    pub fn new(
        outcome: ShadowControlOutcome,
        evidence_digest: [u8; 48],
    ) -> Result<Self, CutoverError> {
        if !nonzero48(&evidence_digest) {
            return Err(CutoverError::MalformedInput("shadow-control-digest"));
        }
        Ok(Self {
            outcome,
            evidence_digest,
        })
    }

    /// Comparison outcome.
    pub const fn outcome(self) -> ShadowControlOutcome {
        self.outcome
    }

    /// Digest of the exact compared shadow/control transcripts.
    pub const fn evidence_digest(self) -> [u8; 48] {
        self.evidence_digest
    }
}

/// Readers-first readiness and shadow-control evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShadowReadiness {
    reports: BTreeMap<[u8; 16], PeerCapabilityReport>,
    backup_restore_verified: bool,
    control_comparison: Option<ShadowControlComparison>,
}

impl ShadowReadiness {
    /// Collects unique readiness reports. Backup verification and the shadow
    /// control comparison remain typed evidence inputs; this reducer checks
    /// their presence and binding shape but does not infer them from a host.
    pub fn new(
        reports: Vec<PeerCapabilityReport>,
        backup_restore_verified: bool,
        control_comparison: Option<ShadowControlComparison>,
    ) -> Result<Self, CutoverError> {
        let mut map = BTreeMap::new();
        let mut sequences = BTreeSet::new();
        for report in reports {
            if !sequences.insert(report.ready_sequence())
                || map.insert(report.instance(), report).is_some()
            {
                return Err(CutoverError::MalformedInput("readiness-ordering"));
            }
        }
        Ok(Self {
            reports: map,
            backup_restore_verified,
            control_comparison,
        })
    }

    fn validate_readers_first(
        &self,
        inventory: &RolloutInventory,
        unit: &CompatibilityUnitPin,
    ) -> Result<(), CutoverError> {
        if !self.backup_restore_verified {
            return Err(CutoverError::BackupRestoreUnverified);
        }
        let mut maximum_reader_sequence = 0u64;
        let mut reader_missing = false;
        for (instance, role) in inventory.iter() {
            if role != PeerRole::Reader {
                continue;
            }
            if let Some(report) = self.reports.get(&instance) {
                report.validate_against_unit(unit, instance)?;
                maximum_reader_sequence = maximum_reader_sequence.max(report.ready_sequence());
            } else {
                reader_missing = true;
            }
        }
        for (instance, role) in inventory.iter() {
            if role == PeerRole::Reader {
                continue;
            }
            if let Some(report) = self.reports.get(&instance) {
                if reader_missing || report.ready_sequence() < maximum_reader_sequence {
                    return Err(CutoverError::ReadersNotFirst);
                }
            }
        }
        Ok(())
    }

    /// Validates that readers may enter the bounded shadow window.
    pub fn validate_shadow_admission(
        &self,
        inventory: &RolloutInventory,
        unit: &CompatibilityUnitPin,
    ) -> Result<(), CutoverError> {
        self.validate_readers_first(inventory, unit)
    }

    /// Validates complete activation readiness for every inventoried role.
    pub fn validate_activation(
        &self,
        inventory: &RolloutInventory,
        unit: &CompatibilityUnitPin,
    ) -> Result<(), CutoverError> {
        self.validate_readers_first(inventory, unit)?;
        if self.control_comparison.is_none() {
            return Err(CutoverError::ActivationNotReady(
                "shadow-control-comparison",
            ));
        }
        if self
            .control_comparison
            .is_some_and(|comparison| comparison.outcome() != ShadowControlOutcome::Matching)
        {
            return Err(CutoverError::ActivationNotReady(
                "shadow-control-divergence",
            ));
        }
        for (instance, _) in inventory.iter() {
            let report = self
                .reports
                .get(&instance)
                .ok_or(CutoverError::InventoryIncomplete("activation-peer"))?;
            report.validate_against_unit(unit, instance)?;
        }
        Ok(())
    }
}

/// One canonical candidate transition package admitted to the activation unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnitTransitionPackagePin {
    digest: [u8; 48],
    bytes: usize,
}

impl UnitTransitionPackagePin {
    /// SHA-384 of the complete canonical package bytes.
    pub const fn digest(&self) -> [u8; 48] {
        self.digest
    }

    /// Complete package length in bytes.
    pub const fn bytes(&self) -> usize {
        self.bytes
    }
}

/// Validates exact candidate-unit package bytes before activation.
///
/// Structural decoding here does not verify authorization. It ensures that
/// the narrower proposed M8 ceiling and canonical package shape are enforced
/// before a package can participate in activation migration bookkeeping.
pub fn validate_unit_transition_package(
    package_bytes: &[u8],
) -> Result<UnitTransitionPackagePin, CutoverError> {
    if package_bytes.len() > M8_UNIT_TRANSITION_PACKAGE_BYTES {
        return Err(CutoverError::TransitionPackageTooLarge {
            bytes: package_bytes.len(),
            limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
        });
    }
    SignedTransitionPackage::decode(package_bytes)
        .map_err(|_| CutoverError::MalformedInput("transition-package-canonical"))?;
    Ok(UnitTransitionPackagePin {
        digest: sha384(package_bytes),
        bytes: package_bytes.len(),
    })
}

/// Migration bookkeeping facts extracted from a canonical transition package.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionLink {
    /// Predecessor roster epoch.
    pub from_epoch: u64,
    /// Digest of the predecessor roster.
    pub from_roster: [u8; 48],
    /// Exact predecessor transition ID.
    pub previous_transition: [u8; 48],
    /// Successor roster epoch.
    pub to_epoch: u64,
    /// Digest of the successor roster.
    pub to_roster: [u8; 48],
    /// SHA-384 transition ID of the exact signed payload.
    pub transition_id: [u8; 48],
    /// Successor policy pin authenticated by the roster verifier.
    pub policy: RosterPolicyPin,
    /// Inclusive cut closing the predecessor epoch.
    pub cut: RosterTransitionCut,
    /// Quorum shape of the successor roster.
    pub quorum: RosterQuorumShape,
    /// Continuity floor imposed by this transition.
    pub continuity_floor: u64,
    /// Exact activation profile pin for this lineage.
    pub profile: ProfilePin,
    /// Complete candidate-unit package digest.
    pub package_digest: [u8; 48],
    /// Complete candidate-unit package length.
    pub package_len: usize,
}

impl TransitionLink {
    /// Extracts migration facts from a canonical package already authorized by
    /// the roster verifier. The successor policy and profile pins are supplied
    /// by that verified authorization context.
    pub fn from_canonical_package(
        package_bytes: &[u8],
        successor_policy: RosterPolicyPin,
        profile: ProfilePin,
    ) -> Result<Self, CutoverError> {
        let package_pin = validate_unit_transition_package(package_bytes)?;
        let package = SignedTransitionPackage::decode(package_bytes)
            .map_err(|_| CutoverError::MalformedInput("transition-package-canonical"))?;
        let transition = package.transition;
        let roster = Roster::decode(&transition.next_roster_bytes)
            .map_err(|_| CutoverError::MalformedInput("transition-next-roster"))?;
        let canonical_roster = roster
            .encode()
            .map_err(|_| CutoverError::MalformedInput("transition-next-roster"))?;
        if canonical_roster != transition.next_roster_bytes
            || roster.epoch != transition.to_epoch
            || sha384(&canonical_roster) != transition.to_roster
        {
            return Err(CutoverError::TransitionChainMismatch(
                "next-roster-canonical",
            ));
        }
        let transition_id =
            pqvcs_wire::roster_transition::RosterTransition::transition_id(&package.payload_bytes);
        Ok(Self {
            from_epoch: transition.from_epoch,
            from_roster: transition.from_roster,
            previous_transition: transition.previous_transition,
            to_epoch: transition.to_epoch,
            to_roster: transition.to_roster,
            transition_id,
            policy: successor_policy,
            cut: RosterTransitionCut {
                last_old_size: transition.last_old_size,
                last_old_root: transition.last_old_root,
                last_old_receipt: transition.last_old_receipt,
            },
            quorum: RosterQuorumShape {
                f: roster.f,
                q: roster.q,
                operators: roster
                    .operators
                    .iter()
                    .map(|operator| operator.id)
                    .collect(),
            },
            continuity_floor: transition.last_old_size,
            profile,
            package_digest: package_pin.digest(),
            package_len: package_pin.bytes(),
        })
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TransitionAnchor {
    scope: RosterEpochScope,
    policy: RosterPolicyPin,
    roster_epoch: u64,
    roster_digest: [u8; 48],
    transition_id: [u8; 48],
    cut: Option<RosterTransitionCut>,
    quorum: RosterQuorumShape,
    continuity_floor: u64,
}

impl TransitionAnchor {
    fn encode(&self, out: &mut Vec<u8>) {
        push_bytes(out, &self.scope.authority_domain);
        push_bytes(out, &self.scope.journal);
        push_bytes(out, &self.scope.repository);
        push_bytes(out, &self.scope.team);
        push_bytes(out, &self.scope.target);
        push_bytes(out, &self.scope.publication_log);
        push_bytes(out, &self.scope.origin);
        push_bytes(out, &self.policy.policy_id);
        push_bytes(out, &self.policy.digest);
        push_u64(out, self.policy.epoch);
        push_u64(out, self.roster_epoch);
        push_bytes(out, &self.roster_digest);
        push_bytes(out, &self.transition_id);
        push_u64(out, u64::from(self.cut.is_some()));
        if let Some(cut) = &self.cut {
            encode_cut(out, cut);
        }
        encode_quorum(out, &self.quorum);
        push_u64(out, self.continuity_floor);
    }
}

fn encode_cut(out: &mut Vec<u8>, cut: &RosterTransitionCut) {
    push_u64(out, cut.last_old_size);
    push_bytes(out, cut.last_old_root.alg.name());
    push_bytes(out, &cut.last_old_root.digest);
    push_bytes(out, &cut.last_old_receipt);
}

fn encode_quorum(out: &mut Vec<u8>, quorum: &RosterQuorumShape) {
    push_u64(out, quorum.f);
    push_u64(out, quorum.q);
    push_u64(
        out,
        u64::try_from(quorum.operators.len()).unwrap_or(u64::MAX),
    );
    for operator in &quorum.operators {
        push_bytes(out, operator);
    }
}

fn encode_link(out: &mut Vec<u8>, link: &TransitionLink) {
    push_u64(out, link.from_epoch);
    push_bytes(out, &link.from_roster);
    push_bytes(out, &link.previous_transition);
    push_u64(out, link.to_epoch);
    push_bytes(out, &link.to_roster);
    push_bytes(out, &link.transition_id);
    push_bytes(out, &link.policy.policy_id);
    push_bytes(out, &link.policy.digest);
    push_u64(out, link.policy.epoch);
    encode_cut(out, &link.cut);
    encode_quorum(out, &link.quorum);
    push_u64(out, link.continuity_floor);
    link.profile.encode(out);
    push_bytes(out, &link.package_digest);
    push_u64(out, u64::try_from(link.package_len).unwrap_or(u64::MAX));
}

fn validate_scope(scope: &RosterEpochScope) -> Result<(), CutoverError> {
    if scope.target.is_empty() || scope.target.len() > MAX_TRANSITION_TARGET_BYTES {
        return Err(CutoverError::MalformedInput("scope-target"));
    }
    if scope.origin.is_empty() || scope.origin.len() > MAX_ORIGIN_BYTES {
        return Err(CutoverError::MalformedInput("scope-origin"));
    }
    Ok(())
}

fn validate_policy(policy: &RosterPolicyPin) -> Result<(), CutoverError> {
    if !nonzero48(&policy.policy_id) || !nonzero48(&policy.digest) {
        return Err(CutoverError::MalformedInput("policy-pin"));
    }
    Ok(())
}

fn validate_link_shape(link: &TransitionLink) -> Result<(), CutoverError> {
    validate_policy(&link.policy)?;
    if !nonzero48(&link.from_roster)
        || !nonzero48(&link.to_roster)
        || !nonzero48(&link.transition_id)
        || !nonzero48(&link.package_digest)
    {
        return Err(CutoverError::TransitionChainMismatch("zero-digest"));
    }
    if link.package_len == 0 || link.package_len > M8_UNIT_TRANSITION_PACKAGE_BYTES {
        return Err(CutoverError::TransitionPackageTooLarge {
            bytes: link.package_len,
            limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
        });
    }
    if link.cut.last_old_size == 0 || link.continuity_floor != link.cut.last_old_size {
        return Err(CutoverError::TransitionChainMismatch("continuity-floor"));
    }
    if !quorum_valid(&link.quorum) {
        return Err(CutoverError::TransitionChainMismatch("successor-quorum"));
    }
    if link.from_epoch.checked_add(1) != Some(link.to_epoch) {
        return Err(CutoverError::TransitionChainMismatch("epoch-successor"));
    }
    if link.cut.last_old_root.alg != HashAlg::Sha384
        && link.cut.last_old_root.alg != HashAlg::Sha512
    {
        return Err(CutoverError::TransitionChainMismatch("cut-root-algorithm"));
    }
    if link.cut.last_old_root.digest.len() != link.cut.last_old_root.alg.width() {
        return Err(CutoverError::TransitionChainMismatch("cut-root-width"));
    }
    Ok(())
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct RetainedTransitionPrefix {
    anchor: TransitionAnchor,
    links: Vec<TransitionLink>,
    outcome_digest: [u8; 48],
}

fn digest_retained_prefix(prefix: &RetainedTransitionPrefix) -> [u8; 48] {
    let mut bytes = b"pqvcs/m8-transition-prefix/v1\0".to_vec();
    prefix.anchor.encode(&mut bytes);
    push_u64(
        &mut bytes,
        u64::try_from(prefix.links.len()).unwrap_or(u64::MAX),
    );
    for link in &prefix.links {
        encode_link(&mut bytes, link);
    }
    sha384(&bytes)
}

/// A verified migration path with a bounded uncheckpointed suffix.
///
/// All mutating methods preserve the complete genesis prefix. Re-anchoring
/// changes the verification starting point only; it never truncates retained
/// public history or makes a private key a replay dependency.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionPathState {
    profile: ProfilePin,
    anchor: TransitionAnchor,
    links: Vec<TransitionLink>,
    retained_prefixes: Vec<RetainedTransitionPrefix>,
}

impl TransitionPathState {
    /// Constructs genesis bookkeeping from the exact canonical epoch-zero roster.
    pub fn genesis_from_roster(
        roster_bytes: &[u8],
        scope: RosterEpochScope,
        policy: RosterPolicyPin,
        profile: ProfilePin,
    ) -> Result<Self, CutoverError> {
        validate_scope(&scope)?;
        validate_policy(&policy)?;
        let roster = Roster::decode(roster_bytes)
            .map_err(|_| CutoverError::MalformedInput("genesis-roster"))?;
        let canonical = roster
            .encode()
            .map_err(|_| CutoverError::MalformedInput("genesis-roster"))?;
        if canonical != roster_bytes || roster.epoch != 0 {
            return Err(CutoverError::TransitionChainMismatch("genesis-roster"));
        }
        if roster.log != scope.publication_log || roster.origin != scope.origin {
            return Err(CutoverError::TransitionChainMismatch("genesis-scope"));
        }
        let quorum = RosterQuorumShape {
            f: roster.f,
            q: roster.q,
            operators: roster
                .operators
                .iter()
                .map(|operator| operator.id)
                .collect(),
        };
        if !quorum_valid(&quorum) {
            return Err(CutoverError::TransitionChainMismatch("genesis-quorum"));
        }
        Ok(Self {
            profile,
            anchor: TransitionAnchor {
                scope,
                policy,
                roster_epoch: 0,
                roster_digest: sha384(roster_bytes),
                transition_id: [0; 48],
                cut: None,
                quorum,
                continuity_floor: 0,
            },
            links: Vec::new(),
            retained_prefixes: Vec::new(),
        })
    }

    /// Exact activation profile pin of this lineage.
    pub const fn profile(&self) -> &ProfilePin {
        &self.profile
    }

    /// Number of transitions since the current trusted anchor.
    pub fn verification_path_len(&self) -> usize {
        self.links.len()
    }

    /// Number of complete retained re-anchor prefixes.
    pub fn retained_prefix_count(&self) -> usize {
        self.retained_prefixes.len()
    }

    /// Current roster epoch.
    pub fn current_roster_epoch(&self) -> u64 {
        self.links
            .last()
            .map_or(self.anchor.roster_epoch, |link| link.to_epoch)
    }

    /// Current roster digest.
    pub fn current_roster_digest(&self) -> [u8; 48] {
        self.links
            .last()
            .map_or(self.anchor.roster_digest, |link| link.to_roster)
    }

    /// Current transition ID, zero at genesis.
    pub fn current_transition_id(&self) -> [u8; 48] {
        self.links
            .last()
            .map_or(self.anchor.transition_id, |link| link.transition_id)
    }

    /// Current successor policy pin.
    pub fn current_policy(&self) -> RosterPolicyPin {
        self.links
            .last()
            .map_or(self.anchor.policy, |link| link.policy)
    }

    /// Current inclusive predecessor cut, absent at genesis.
    pub fn current_cut(&self) -> Option<&RosterTransitionCut> {
        self.links
            .last()
            .map_or(self.anchor.cut.as_ref(), |link| Some(&link.cut))
    }

    /// Current continuity floor.
    pub fn current_continuity_floor(&self) -> u64 {
        self.links
            .last()
            .map_or(self.anchor.continuity_floor, |link| link.continuity_floor)
    }

    fn current_quorum(&self) -> &RosterQuorumShape {
        self.links
            .last()
            .map_or(&self.anchor.quorum, |link| &link.quorum)
    }

    fn encode_current_state(&self) -> Vec<u8> {
        let mut out = b"pqvcs/m8-transition-current/v1\0".to_vec();
        self.anchor.scope.encode_scopeless_identity(&mut out);
        self.current_policy().encode_pin(&mut out);
        push_u64(&mut out, self.current_roster_epoch());
        push_bytes(&mut out, &self.current_roster_digest());
        push_bytes(&mut out, &self.current_transition_id());
        push_u64(&mut out, u64::from(self.current_cut().is_some()));
        if let Some(cut) = self.current_cut() {
            encode_cut(&mut out, cut);
        }
        encode_quorum(&mut out, self.current_quorum());
        push_u64(&mut out, self.current_continuity_floor());
        self.profile.encode(&mut out);
        out
    }

    /// Digest of the current replay outcome, independent of anchor choice.
    pub fn current_outcome_digest(&self) -> [u8; 48] {
        sha384(&self.encode_current_state())
    }

    fn path_digest(&self) -> [u8; 48] {
        let mut bytes = b"pqvcs/m8-transition-path/v1\0".to_vec();
        self.anchor.encode(&mut bytes);
        push_u64(
            &mut bytes,
            u64::try_from(self.links.len()).unwrap_or(u64::MAX),
        );
        for link in &self.links {
            encode_link(&mut bytes, link);
        }
        sha384(&bytes)
    }

    /// Digest covering every retained prefix plus the active bounded path.
    pub fn retained_history_digest(&self) -> [u8; 48] {
        let mut bytes = b"pqvcs/m8-transition-history/v1\0".to_vec();
        push_u64(
            &mut bytes,
            u64::try_from(self.retained_prefixes.len()).unwrap_or(u64::MAX),
        );
        for prefix in &self.retained_prefixes {
            push_bytes(&mut bytes, &digest_retained_prefix(prefix));
            push_bytes(&mut bytes, &prefix.outcome_digest);
        }
        push_bytes(&mut bytes, &self.path_digest());
        sha384(&bytes)
    }

    /// Whether the bookkeeping still starts at the genesis prefix.
    pub fn history_is_complete_from_genesis(&self) -> bool {
        self.anchor.roster_epoch == 0
            || self
                .retained_prefixes
                .first()
                .is_some_and(|prefix| prefix.anchor.roster_epoch == 0)
    }

    /// Records one already roster-verified transition in the bounded path.
    pub fn record_verified_transition(&mut self, link: TransitionLink) -> Result<(), CutoverError> {
        if self.links.len() >= MAX_TRANSITIONS_PER_PATH {
            return Err(CutoverError::TransitionChainBound {
                index: MAX_TRANSITIONS_PER_PATH,
            });
        }
        validate_link_shape(&link)?;
        if link.profile != self.profile {
            return Err(CutoverError::ProfileMismatch("cross-profile-rotation"));
        }
        if link.from_epoch != self.current_roster_epoch() {
            return Err(CutoverError::TransitionChainMismatch("from-epoch"));
        }
        if link.from_roster != self.current_roster_digest() {
            return Err(CutoverError::TransitionChainMismatch("from-roster"));
        }
        if link.previous_transition != self.current_transition_id() {
            return Err(CutoverError::TransitionChainMismatch("previous-transition"));
        }
        let current_policy = self.current_policy();
        if link.policy.policy_id != current_policy.policy_id {
            return Err(CutoverError::TransitionChainMismatch("policy-id"));
        }
        if current_policy.epoch.checked_add(1) != Some(link.policy.epoch) {
            return Err(CutoverError::TransitionChainMismatch("policy-epoch"));
        }
        if link.cut.last_old_size < self.current_continuity_floor() {
            return Err(CutoverError::TransitionChainMismatch(
                "continuity-floor-regression",
            ));
        }
        self.links.push(link);
        Ok(())
    }

    /// Constructs the exact checkpoint pin for the current state.
    pub fn checkpoint_pin(&self) -> Result<TransitionCheckpoint, CutoverError> {
        let cut = self
            .current_cut()
            .cloned()
            .ok_or(CutoverError::CheckpointOverlapMismatch(
                "genesis-checkpoint",
            ))?;
        if self.current_transition_id() == [0; 48] {
            return Err(CutoverError::CheckpointOverlapMismatch(
                "genesis-checkpoint",
            ));
        }
        Ok(TransitionCheckpoint {
            scope: self.anchor.scope.clone(),
            policy: self.current_policy(),
            roster_epoch: self.current_roster_epoch(),
            roster_digest: self.current_roster_digest(),
            last_transition: self.current_transition_id(),
            cut,
            quorum: self.current_quorum().clone(),
            continuity_floor: self.current_continuity_floor(),
            profile: self.profile.clone(),
        })
    }

    /// Verifies and explicitly installs a checkpoint overlap pin.
    pub fn install_checkpoint(
        &self,
        checkpoint: &TransitionCheckpoint,
        authority_evidence: &[u8],
        verifier: &dyn CheckpointAuthorityVerifier,
        overlap: &CheckpointOverlapProof,
    ) -> Result<InstalledTransitionCheckpoint, CutoverError> {
        self.check_checkpoint_matches(checkpoint)?;
        if authority_evidence.is_empty() || authority_evidence.len() > CHECKPOINT_EVIDENCE_MAX_BYTES
        {
            return Err(CutoverError::CheckpointAuthorityInvalid);
        }
        if !verifier.verify_checkpoint_authority(checkpoint, authority_evidence) {
            return Err(CutoverError::CheckpointAuthorityInvalid);
        }
        let outcome = self.current_outcome_digest();
        if overlap.prior_anchor_outcome_digest != outcome
            || overlap.checkpoint_outcome_digest != outcome
        {
            return Err(CutoverError::CheckpointOverlapMismatch("outcome-digest"));
        }
        if !nonzero48(&overlap.prior_anchor_export_digest)
            || !nonzero48(&overlap.checkpoint_export_digest)
        {
            return Err(CutoverError::CheckpointOverlapMismatch("export-digest"));
        }
        if overlap.retained_history_digest != self.retained_history_digest() {
            return Err(CutoverError::CheckpointOverlapMismatch("retained-history"));
        }
        Ok(InstalledTransitionCheckpoint {
            checkpoint: checkpoint.clone(),
            overlap: overlap.clone(),
        })
    }

    fn check_checkpoint_matches(
        &self,
        checkpoint: &TransitionCheckpoint,
    ) -> Result<(), CutoverError> {
        if checkpoint.scope != self.anchor.scope {
            return Err(CutoverError::CheckpointOverlapMismatch("scope"));
        }
        if checkpoint.policy != self.current_policy() {
            return Err(CutoverError::CheckpointOverlapMismatch("policy"));
        }
        if checkpoint.roster_epoch != self.current_roster_epoch() {
            return Err(CutoverError::CheckpointOverlapMismatch("roster-epoch"));
        }
        if checkpoint.roster_digest != self.current_roster_digest() {
            return Err(CutoverError::CheckpointOverlapMismatch("roster-digest"));
        }
        if checkpoint.last_transition != self.current_transition_id() {
            return Err(CutoverError::CheckpointOverlapMismatch("last-transition"));
        }
        if self.current_cut() != Some(&checkpoint.cut) {
            return Err(CutoverError::CheckpointOverlapMismatch("cut"));
        }
        if checkpoint.quorum != *self.current_quorum() {
            return Err(CutoverError::CheckpointOverlapMismatch("quorum"));
        }
        if checkpoint.continuity_floor != self.current_continuity_floor() {
            return Err(CutoverError::CheckpointOverlapMismatch("continuity-floor"));
        }
        if checkpoint.profile != self.profile {
            return Err(CutoverError::CheckpointOverlapMismatch("profile"));
        }
        Ok(())
    }

    fn anchor_matches_checkpoint(&self, checkpoint: &TransitionCheckpoint) -> bool {
        self.anchor.roster_epoch == checkpoint.roster_epoch
            && self.anchor.roster_digest == checkpoint.roster_digest
            && self.anchor.transition_id == checkpoint.last_transition
            && self.anchor.cut.as_ref() == Some(&checkpoint.cut)
            && self.anchor.continuity_floor == checkpoint.continuity_floor
    }

    /// Re-anchors verification to an explicitly installed checkpoint while
    /// retaining the entire prior prefix. Exact retry is inert.
    pub fn reanchor(
        &mut self,
        installed: &InstalledTransitionCheckpoint,
    ) -> Result<ReanchorReceipt, CutoverError> {
        let checkpoint = installed.checkpoint();
        let already = self.links.is_empty() && self.anchor_matches_checkpoint(checkpoint);
        if already
            && self
                .retained_prefixes
                .iter()
                .any(|prefix| prefix.outcome_digest == self.current_outcome_digest())
        {
            return Ok(ReanchorReceipt {
                inert: true,
                retained_prefixes: self.retained_prefixes.len(),
            });
        }
        if already {
            return Err(CutoverError::CheckpointOverlapMismatch(
                "missing-retained-prefix",
            ));
        }
        self.check_checkpoint_matches(checkpoint)?;
        let prefix = RetainedTransitionPrefix {
            anchor: self.anchor.clone(),
            links: self.links.clone(),
            outcome_digest: self.current_outcome_digest(),
        };
        self.retained_prefixes.push(prefix);
        self.anchor = TransitionAnchor {
            scope: checkpoint.scope.clone(),
            policy: checkpoint.policy,
            roster_epoch: checkpoint.roster_epoch,
            roster_digest: checkpoint.roster_digest,
            transition_id: checkpoint.last_transition,
            cut: Some(checkpoint.cut.clone()),
            quorum: checkpoint.quorum.clone(),
            continuity_floor: checkpoint.continuity_floor,
        };
        self.links.clear();
        Ok(ReanchorReceipt {
            inert: false,
            retained_prefixes: self.retained_prefixes.len(),
        })
    }
}

trait EncodeScopeIdentity {
    fn encode_scopeless_identity(&self, out: &mut Vec<u8>);
}

impl EncodeScopeIdentity for RosterEpochScope {
    fn encode_scopeless_identity(&self, out: &mut Vec<u8>) {
        push_bytes(out, &self.authority_domain);
        push_bytes(out, &self.journal);
        push_bytes(out, &self.repository);
        push_bytes(out, &self.team);
        push_bytes(out, &self.target);
        push_bytes(out, &self.publication_log);
        push_bytes(out, &self.origin);
    }
}

trait EncodePolicyPin {
    fn encode_pin(&self, out: &mut Vec<u8>);
}

impl EncodePolicyPin for RosterPolicyPin {
    fn encode_pin(&self, out: &mut Vec<u8>) {
        push_bytes(out, &self.policy_id);
        push_bytes(out, &self.digest);
        push_u64(out, self.epoch);
    }
}

/// Exact typed checkpoint binding authority, scope, policy, roster, last
/// transition, cut, quorum and continuity floor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TransitionCheckpoint {
    /// Stable roster lineage scope.
    pub scope: RosterEpochScope,
    /// Current authorized policy pin.
    pub policy: RosterPolicyPin,
    /// Current roster epoch.
    pub roster_epoch: u64,
    /// Digest of the exact current canonical roster.
    pub roster_digest: [u8; 48],
    /// Exact last transition ID.
    pub last_transition: [u8; 48],
    /// Inclusive predecessor cut.
    pub cut: RosterTransitionCut,
    /// Current roster quorum shape.
    pub quorum: RosterQuorumShape,
    /// Current continuity floor.
    pub continuity_floor: u64,
    /// Exact activation profile pin.
    pub profile: ProfilePin,
}

/// Supplied overlap replay and export evidence for checkpoint installation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckpointOverlapProof {
    /// Outcome replayed from the previous independently trusted anchor.
    pub prior_anchor_outcome_digest: [u8; 48],
    /// Outcome replayed from the candidate checkpoint anchor.
    pub checkpoint_outcome_digest: [u8; 48],
    /// Nonzero digest of the exported old-anchor path.
    pub prior_anchor_export_digest: [u8; 48],
    /// Nonzero digest of the exported checkpoint-anchor path.
    pub checkpoint_export_digest: [u8; 48],
    /// Digest of complete retained history before re-anchoring.
    pub retained_history_digest: [u8; 48],
}

/// Independent authority validation seam for checkpoint evidence.
pub trait CheckpointAuthorityVerifier {
    /// Verifies exact public authority evidence for `checkpoint`.
    fn verify_checkpoint_authority(
        &self,
        checkpoint: &TransitionCheckpoint,
        authority_evidence: &[u8],
    ) -> bool;
}

impl<F> CheckpointAuthorityVerifier for F
where
    F: Fn(&TransitionCheckpoint, &[u8]) -> bool,
{
    fn verify_checkpoint_authority(
        &self,
        checkpoint: &TransitionCheckpoint,
        authority_evidence: &[u8],
    ) -> bool {
        self(checkpoint, authority_evidence)
    }
}

/// A checkpoint explicitly installed after authority and overlap verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstalledTransitionCheckpoint {
    checkpoint: TransitionCheckpoint,
    overlap: CheckpointOverlapProof,
}

impl InstalledTransitionCheckpoint {
    /// Installed checkpoint pin.
    pub const fn checkpoint(&self) -> &TransitionCheckpoint {
        &self.checkpoint
    }

    /// Overlap evidence accepted at installation.
    pub const fn overlap(&self) -> &CheckpointOverlapProof {
        &self.overlap
    }
}

/// Result of checkpoint re-anchoring.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReanchorReceipt {
    /// Whether this was an exact inert retry.
    pub inert: bool,
    /// Number of complete retained prefixes after the operation.
    pub retained_prefixes: usize,
}

/// Half-open pinned shadow window `[start_ms, deadline_ms)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ShadowWindow {
    start_ms: u64,
    deadline_ms: u64,
}

impl ShadowWindow {
    /// Constructs a finite window no longer than the M8 qualification maximum.
    pub fn new(start_ms: u64, deadline_ms: u64) -> Result<Self, CutoverError> {
        let duration = deadline_ms
            .checked_sub(start_ms)
            .ok_or(CutoverError::ShadowWindowInvalid("deadline-before-start"))?;
        if duration == 0 {
            return Err(CutoverError::ShadowWindowInvalid("empty-window"));
        }
        if duration > M8_SHADOW_WINDOW_MAX_MS {
            return Err(CutoverError::ShadowWindowInvalid("window-too-long"));
        }
        Ok(Self {
            start_ms,
            deadline_ms,
        })
    }

    /// Inclusive window start in milliseconds.
    pub const fn start_ms(self) -> u64 {
        self.start_ms
    }

    /// Exclusive deadline in milliseconds.
    pub const fn deadline_ms(self) -> u64 {
        self.deadline_ms
    }

    /// Duration in milliseconds.
    pub fn duration_ms(self) -> u64 {
        self.deadline_ms.saturating_sub(self.start_ms)
    }

    fn validate_open(self, now_ms: u64) -> Result<(), CutoverError> {
        if now_ms < self.start_ms {
            return Err(CutoverError::ShadowWindowNotOpen);
        }
        if now_ms >= self.deadline_ms {
            return Err(CutoverError::ShadowWindowExpired);
        }
        Ok(())
    }
}

/// Pinned cutover plan selected before shadowing starts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutoverPlan {
    unit: CompatibilityUnitPin,
    window: ShadowWindow,
    inventory: RolloutInventory,
    minimum_writer_version: u64,
    review_digest: [u8; 48],
}

impl CutoverPlan {
    /// Validates one reviewed activation plan.
    pub fn new(
        unit: CompatibilityUnitPin,
        window: ShadowWindow,
        inventory: RolloutInventory,
        minimum_writer_version: u64,
        review_digest: [u8; 48],
    ) -> Result<Self, CutoverError> {
        if minimum_writer_version < PROTECTED_WRITER_VERSION {
            return Err(CutoverError::MalformedInput("minimum-writer-version"));
        }
        if !nonzero48(&review_digest) {
            return Err(CutoverError::MalformedInput("review-digest"));
        }
        Ok(Self {
            unit,
            window,
            inventory,
            minimum_writer_version,
            review_digest,
        })
    }

    /// Complete all-or-none compatibility unit.
    pub const fn unit(&self) -> &CompatibilityUnitPin {
        &self.unit
    }

    /// Pinned finite shadow window.
    pub const fn window(&self) -> ShadowWindow {
        self.window
    }

    /// Active rollout inventory.
    pub const fn inventory(&self) -> &RolloutInventory {
        &self.inventory
    }

    /// Minimum writer generation after activation.
    pub const fn minimum_writer_version(&self) -> u64 {
        self.minimum_writer_version
    }

    /// Digest of the reviewed window authorization.
    pub const fn review_digest(&self) -> [u8; 48] {
        self.review_digest
    }
}

/// Durable cutover phase.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CutoverPhase {
    /// No shadow attempt is open.
    Planned,
    /// Readers-first shadowing is open and writes to the new unit are denied.
    Shadow,
    /// New legacy writes are fenced while pending intents drain.
    Draining,
    /// Activation commit is durable and writer floor is installed.
    Activated,
    /// The pre-commit attempt stopped; the previous writer floor remains.
    Aborted,
}

/// Reason a pre-activation attempt stopped.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AbortReason {
    /// Operator or safety control stopped the reviewed attempt.
    ManualAbort,
    /// The pinned deadline arrived before complete readiness.
    DeadlineExceeded,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct AbortRecord {
    review_digest: [u8; 48],
    reason: AbortReason,
    generation: u64,
}

/// Evidence dependency floor required for retained public verification history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HistoryRetentionFloor {
    /// Oldest retained policy epoch; must remain zero in this unit.
    pub oldest_policy_epoch: u64,
    /// Oldest retained roster epoch; must remain zero in this unit.
    pub oldest_roster_epoch: u64,
    /// Oldest retained receipt sequence; must remain zero in this unit.
    pub oldest_receipt_sequence: u64,
    /// Whether policy requires strict native-head evidence.
    pub strict_native_heads_required: bool,
    /// Exact retained public dependency kinds.
    pub dependency_kinds: BTreeSet<EvidenceKind>,
    /// Digest of the public export closure inventory.
    pub export_closure_digest: [u8; 48],
    /// Whether replay claims a private signing key is required.
    pub requires_private_key: bool,
}

impl HistoryRetentionFloor {
    /// Required public evidence kinds for the policy shape.
    pub fn required_dependency_kinds(strict_native_heads_required: bool) -> BTreeSet<EvidenceKind> {
        let mut kinds = BTreeSet::from([
            EvidenceKind::Anchor,
            EvidenceKind::PolicyChain,
            EvidenceKind::Transition,
            EvidenceKind::Roster,
            EvidenceKind::Request,
            EvidenceKind::Receipt,
            EvidenceKind::Checkpoint,
            EvidenceKind::ChainLink,
            EvidenceKind::GitMapping,
            EvidenceKind::LiveCheck,
        ]);
        if strict_native_heads_required {
            kinds.insert(EvidenceKind::StrictItem);
        }
        kinds
    }

    /// Validates the no-truncation, public-only retention floor.
    pub fn validate(&self) -> Result<(), CutoverError> {
        if self.oldest_policy_epoch != 0
            || self.oldest_roster_epoch != 0
            || self.oldest_receipt_sequence != 0
        {
            return Err(CutoverError::HistoryTruncated("genesis-floor"));
        }
        if self.requires_private_key {
            return Err(CutoverError::PrivateKeyRetentionRequired);
        }
        if !nonzero48(&self.export_closure_digest) {
            return Err(CutoverError::HistoryTruncated("export-closure"));
        }
        let required = Self::required_dependency_kinds(self.strict_native_heads_required);
        if self.dependency_kinds != required {
            return Err(CutoverError::HistoryTruncated("dependency-kinds"));
        }
        Ok(())
    }
}

/// One durable activation record installed by the atomic compare-and-swap.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActivationRecord {
    /// Complete activated compatibility unit.
    pub unit: CompatibilityUnitPin,
    /// Minimum writer generation admitted after activation.
    pub minimum_writer_version: u64,
    /// Durable generation of the activation commit.
    pub activation_generation: u64,
    /// Authorized policy pointer.
    pub policy: RosterPolicyPin,
    /// Activated roster epoch.
    pub roster_epoch: u64,
    /// Digest of the activated canonical roster.
    pub roster_digest: [u8; 48],
    /// Exact active transition ID, zero only at genesis activation.
    pub transition_id: [u8; 48],
    /// Inclusive predecessor cut when activated after genesis.
    pub cut: Option<RosterTransitionCut>,
    /// Current continuity floor.
    pub continuity_floor: u64,
    /// Public verification history floor.
    pub history_floor: HistoryRetentionFloor,
}

/// One pending target intent whose disposition must be resolved before commit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PendingIntent {
    /// Canonical request digest.
    pub request_digest: [u8; 48],
    /// Whether the intent is still unresolved.
    pub unresolved: bool,
}

impl PendingIntent {
    /// Constructs a resolved intent.
    pub fn resolved(request_digest: [u8; 48]) -> Self {
        Self {
            request_digest,
            unresolved: false,
        }
    }

    /// Constructs an unresolved intent.
    pub fn unresolved(request_digest: [u8; 48]) -> Self {
        Self {
            request_digest,
            unresolved: true,
        }
    }
}

/// Durable cutover state. All fields are modified only by reducer methods.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutoverDurableState {
    generation: u64,
    writer_floor: u64,
    phase: CutoverPhase,
    plan: Option<CutoverPlan>,
    activation: Option<ActivationRecord>,
    last_abort: Option<AbortRecord>,
    finalized_reviews: BTreeSet<[u8; 48]>,
}

impl Default for CutoverDurableState {
    fn default() -> Self {
        Self::new()
    }
}

impl CutoverDurableState {
    /// Initial pre-upgrade state with only the legacy writer floor.
    pub const fn new() -> Self {
        Self {
            generation: 0,
            writer_floor: LEGACY_WRITER_VERSION,
            phase: CutoverPhase::Planned,
            plan: None,
            activation: None,
            last_abort: None,
            finalized_reviews: BTreeSet::new(),
        }
    }

    /// Durable compare-and-swap generation.
    pub const fn generation(&self) -> u64 {
        self.generation
    }

    /// Current durable minimum writer generation.
    pub const fn writer_floor(&self) -> u64 {
        self.writer_floor
    }

    /// Current phase.
    pub const fn phase(&self) -> CutoverPhase {
        self.phase
    }

    /// Active or most recent pinned plan.
    pub fn plan(&self) -> Option<&CutoverPlan> {
        self.plan.as_ref()
    }

    /// Durable activation record, if committed.
    pub fn activation(&self) -> Option<&ActivationRecord> {
        self.activation.as_ref()
    }

    fn next_generation(&self) -> Result<u64, CutoverError> {
        self.generation
            .checked_add(1)
            .ok_or(CutoverError::MalformedInput("generation-overflow"))
    }

    /// Opens the pinned readers-first shadow window. Exact retry is inert.
    pub fn open_shadow(
        &mut self,
        plan: CutoverPlan,
        readiness: &ShadowReadiness,
        now_ms: u64,
    ) -> Result<OpenShadowReceipt, CutoverError> {
        if self.phase == CutoverPhase::Activated {
            return Err(CutoverError::ForwardOnlyRecovery);
        }
        if matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
            if self.plan.as_ref() == Some(&plan) {
                return Ok(OpenShadowReceipt {
                    generation: self.generation,
                    inert: true,
                });
            }
            return Err(CutoverError::ActivationNotReady("conflicting-shadow-plan"));
        }
        if self.finalized_reviews.contains(&plan.review_digest()) {
            return Err(CutoverError::ShadowAttemptFinalized);
        }
        plan.window().validate_open(now_ms)?;
        readiness.validate_shadow_admission(plan.inventory(), plan.unit())?;
        let generation = self.next_generation()?;
        self.generation = generation;
        self.phase = CutoverPhase::Shadow;
        self.plan = Some(plan);
        self.last_abort = None;
        Ok(OpenShadowReceipt {
            generation,
            inert: false,
        })
    }

    /// Aborts before activation. The same finalized attempt cannot be reopened;
    /// a distinct reviewed window receives a distinct review digest.
    pub fn abort_shadow(
        &mut self,
        reason: AbortReason,
        now_ms: u64,
    ) -> Result<AbortReceipt, CutoverError> {
        if self.phase == CutoverPhase::Activated {
            return Err(CutoverError::ForwardOnlyRecovery);
        }
        if self.phase == CutoverPhase::Aborted {
            if let (Some(plan), Some(abort)) = (self.plan.as_ref(), self.last_abort.as_ref()) {
                if abort.reason == reason && abort.review_digest == plan.review_digest() {
                    return Ok(AbortReceipt {
                        generation: abort.generation,
                        inert: true,
                    });
                }
            }
            return Err(CutoverError::ShadowAttemptFinalized);
        }
        if !matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
            return Err(CutoverError::ActivationNotReady("no-open-shadow"));
        }
        let plan = self
            .plan
            .as_ref()
            .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
        if reason == AbortReason::DeadlineExceeded && now_ms < plan.window().deadline_ms() {
            return Err(CutoverError::ShadowWindowInvalid("deadline-not-reached"));
        }
        let generation = self.next_generation()?;
        let review_digest = plan.review_digest();
        self.generation = generation;
        self.phase = CutoverPhase::Aborted;
        self.last_abort = Some(AbortRecord {
            review_digest,
            reason,
            generation,
        });
        self.finalized_reviews.insert(review_digest);
        Ok(AbortReceipt {
            generation,
            inert: false,
        })
    }

    fn validate_ready_for_activation(
        &self,
        readiness: &ShadowReadiness,
        now_ms: u64,
        allow_draining: bool,
    ) -> Result<&CutoverPlan, CutoverError> {
        if self.phase != CutoverPhase::Shadow
            && !(allow_draining && self.phase == CutoverPhase::Draining)
        {
            return Err(CutoverError::ActivationNotReady("shadow-phase"));
        }
        let plan = self
            .plan
            .as_ref()
            .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
        plan.window().validate_open(now_ms)?;
        readiness.validate_activation(plan.inventory(), plan.unit())?;
        Ok(plan)
    }

    /// Purely validates complete activation readiness without changing state.
    pub fn validate_activation_readiness(
        &self,
        readiness: &ShadowReadiness,
        now_ms: u64,
    ) -> Result<(), CutoverError> {
        self.validate_ready_for_activation(readiness, now_ms, false)?;
        Ok(())
    }

    /// Installs the pre-commit target drain fence. Exact retry is inert.
    pub fn fence_target_for_activation(
        &mut self,
        readiness: &ShadowReadiness,
        now_ms: u64,
    ) -> Result<DrainFenceReceipt, CutoverError> {
        if self.phase == CutoverPhase::Draining {
            return Ok(DrainFenceReceipt {
                generation: self.generation,
                inert: true,
            });
        }
        self.validate_ready_for_activation(readiness, now_ms, false)?;
        let generation = self.next_generation()?;
        self.generation = generation;
        self.phase = CutoverPhase::Draining;
        Ok(DrainFenceReceipt {
            generation,
            inert: false,
        })
    }

    /// Atomically installs activation and the irreversible writer floor.
    ///
    /// Every validation completes before any durable field is assigned. A
    /// failed partial peer, unresolved intent, expired window or generation
    /// conflict therefore leaves the input state unchanged. Exact commit
    /// retries are resolved by authoritative reread rather than by repeating
    /// the mutation.
    pub fn commit_activation(
        &mut self,
        readiness: &ShadowReadiness,
        path: &TransitionPathState,
        history_floor: &HistoryRetentionFloor,
        pending_intents: &[PendingIntent],
        now_ms: u64,
        expected_generation: u64,
    ) -> Result<ActivationRecord, CutoverError> {
        if self.generation != expected_generation {
            return Err(CutoverError::ActivationCasConflict {
                expected: expected_generation,
                actual: self.generation,
            });
        }
        let plan = self
            .validate_ready_for_activation(readiness, now_ms, true)?
            .clone();
        if self.phase != CutoverPhase::Draining {
            return Err(CutoverError::ActivationNotReady("target-not-draining"));
        }
        if path.profile() != plan.unit().profile() {
            return Err(CutoverError::ProfileMismatch("activation-rotation-profile"));
        }
        history_floor.validate()?;
        for intent in pending_intents {
            if !nonzero48(&intent.request_digest) || intent.unresolved {
                return Err(CutoverError::PendingIntentUnresolved);
            }
        }
        let activation_generation = self.next_generation()?;
        let record = ActivationRecord {
            unit: plan.unit().clone(),
            minimum_writer_version: plan.minimum_writer_version(),
            activation_generation,
            policy: path.current_policy(),
            roster_epoch: path.current_roster_epoch(),
            roster_digest: path.current_roster_digest(),
            transition_id: path.current_transition_id(),
            cut: path.current_cut().cloned(),
            continuity_floor: path.current_continuity_floor(),
            history_floor: history_floor.clone(),
        };
        self.generation = activation_generation;
        self.writer_floor = plan.minimum_writer_version();
        self.activation = Some(record.clone());
        self.phase = CutoverPhase::Activated;
        self.plan = Some(plan);
        self.last_abort = None;
        Ok(record)
    }

    /// Admits a write under the durable pre/post-cut writer floor.
    pub fn admit_write(
        &self,
        request: &WriteRequest,
        writer_report: Option<&PeerCapabilityReport>,
    ) -> Result<WriteAdmission, CutoverError> {
        if let WriteRequest::ExactCompletedRetry = request {
            return Ok(WriteAdmission::ExactRetryReadOnly);
        }
        let WriteRequest::New {
            class,
            writer_version,
            source_generation,
        } = request
        else {
            return Err(CutoverError::MalformedInput("write-request"));
        };
        if *writer_version == 0 {
            return Err(CutoverError::MalformedInput("writer-version"));
        }
        match class {
            WriteClass::LegacyV1 => {
                if self.activation.is_some() {
                    return Err(CutoverError::WriterFloorViolation {
                        floor: self.writer_floor,
                        writer: *writer_version,
                    });
                }
                if self.phase == CutoverPhase::Draining {
                    return Err(CutoverError::TargetDrainFence);
                }
                Ok(WriteAdmission::LegacyPreCut)
            }
            WriteClass::ProtectedV2 => {
                if let Some(activation) = self.activation.as_ref() {
                    if *writer_version < activation.minimum_writer_version {
                        return Err(CutoverError::WriterFloorViolation {
                            floor: activation.minimum_writer_version,
                            writer: *writer_version,
                        });
                    }
                    if *source_generation < activation.activation_generation {
                        return Err(CutoverError::StaleWriterGeneration {
                            floor_generation: activation.activation_generation,
                            offered_generation: *source_generation,
                        });
                    }
                    let plan = self
                        .plan
                        .as_ref()
                        .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
                    let report =
                        writer_report.ok_or(CutoverError::InventoryIncomplete("writer"))?;
                    if plan.inventory().role_of(&report.instance()) != Some(PeerRole::Writer) {
                        return Err(CutoverError::InventoryIncomplete("writer"));
                    }
                    report.validate_against_unit(&activation.unit, report.instance())?;
                    Ok(WriteAdmission::ProtectedActivated)
                } else if matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
                    Err(CutoverError::ShadowWriteDenied)
                } else {
                    Err(CutoverError::ActivationNotReady(
                        "compatibility-unit-inactive",
                    ))
                }
            }
        }
    }

    /// Admits a read. Historical v1 reads remain available indefinitely;
    /// protected candidate reads require the complete unit capability floor.
    pub fn admit_read(
        &self,
        class: ReadClass,
        reader_report: Option<&PeerCapabilityReport>,
        now_ms: u64,
    ) -> Result<ReadAdmission, CutoverError> {
        if class == ReadClass::HistoricalV1 {
            return Ok(ReadAdmission::HistoricalV1);
        }
        let (unit, inventory, shadow_only) = if let Some(activation) = self.activation.as_ref() {
            let plan = self
                .plan
                .as_ref()
                .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
            (&activation.unit, plan.inventory(), false)
        } else if matches!(self.phase, CutoverPhase::Shadow | CutoverPhase::Draining) {
            let plan = self
                .plan
                .as_ref()
                .ok_or(CutoverError::ActivationNotReady("missing-plan"))?;
            plan.window().validate_open(now_ms)?;
            (plan.unit(), plan.inventory(), true)
        } else {
            return Err(CutoverError::ActivationNotReady(
                "compatibility-unit-inactive",
            ));
        };
        let report = reader_report.ok_or(CutoverError::InventoryIncomplete("reader"))?;
        if inventory.role_of(&report.instance()) != Some(PeerRole::Reader) {
            return Err(CutoverError::InventoryIncomplete("reader"));
        }
        report.validate_against_unit(unit, report.instance())?;
        if shadow_only {
            Ok(ReadAdmission::ShadowV2)
        } else {
            Ok(ReadAdmission::ActivatedV2)
        }
    }

    /// Reports whether binary rollback is still compatible or activation has
    /// made recovery forward-only.
    pub fn rollback_decision(&self) -> RollbackDecision {
        if let Some(activation) = self.activation.as_ref() {
            RollbackDecision::ForwardOnlyRequired {
                activation_generation: activation.activation_generation,
            }
        } else {
            RollbackDecision::CompatibleBeforeCommit {
                retains_data_and_fences: true,
            }
        }
    }
}

/// Receipt for opening a shadow window.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OpenShadowReceipt {
    /// Durable generation after the open, or the existing generation for retry.
    pub generation: u64,
    /// Whether this was an exact inert retry.
    pub inert: bool,
}

/// Receipt for aborting a shadow attempt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbortReceipt {
    /// Durable generation of the abort record.
    pub generation: u64,
    /// Whether this was an exact inert retry.
    pub inert: bool,
}

/// Receipt for installing the target drain fence.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DrainFenceReceipt {
    /// Durable generation of the drain fence.
    pub generation: u64,
    /// Whether this was an exact inert retry.
    pub inert: bool,
}

/// Kind of write requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteClass {
    /// Historical unprotected v1 write path.
    LegacyV1,
    /// Candidate protected v2 write path.
    ProtectedV2,
}

/// One write admission request.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteRequest {
    /// A new logical write.
    New {
        /// Wire/schema class of the write.
        class: WriteClass,
        /// Writer generation offered by the caller.
        writer_version: u64,
        /// Durable state generation from which the write was derived. A value
        /// below the activation generation identifies a queued stale write.
        source_generation: u64,
    },
    /// An exact already-completed retry whose original receipt is read-only.
    ExactCompletedRetry,
}

/// Write admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WriteAdmission {
    /// Unchanged authorized legacy path before activation.
    LegacyPreCut,
    /// Activated protected write at or above the installed floor.
    ProtectedActivated,
    /// Exact completed retry returns its original receipt without mutation.
    ExactRetryReadOnly,
}

/// Kind of read requested.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadClass {
    /// Historical offline/live v1 read.
    HistoricalV1,
    /// Candidate protected v2 read.
    ProtectedV2,
}

/// Read admission result.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReadAdmission {
    /// Historical v1 evidence remains readable.
    HistoricalV1,
    /// Protected read inside the bounded pre-activation shadow.
    ShadowV2,
    /// Protected read after activation.
    ActivatedV2,
}

/// Rollback compatibility decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RollbackDecision {
    /// Activation has not committed; compatible binary rollback may retain
    /// data and fences without rolling back history.
    CompatibleBeforeCommit {
        /// Whether data and fences are retained.
        retains_data_and_fences: bool,
    },
    /// Activation committed; only forward recovery is permitted.
    ForwardOnlyRequired {
        /// Durable activation generation.
        activation_generation: u64,
    },
}

/// Resolution of an uncertain activation commit after authoritative reread.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UncertainCommitResolution {
    /// The commit is durable even if its reply was lost; recovery is forward-only.
    ActivatedForwardOnly(Box<ActivationRecord>),
    /// The commit is absent, so the pre-cut rollback rules still apply.
    NotCommittedBeforeCut,
}

/// Resolves an uncertain commit only from authoritative state.
pub fn resolve_uncertain_commit(
    authoritative_reread: Option<&CutoverDurableState>,
) -> Result<UncertainCommitResolution, CutoverError> {
    let state = authoritative_reread.ok_or(CutoverError::MissingAuthoritativeReread)?;
    if let Some(activation) = state.activation() {
        Ok(UncertainCommitResolution::ActivatedForwardOnly(Box::new(
            activation.clone(),
        )))
    } else {
        Ok(UncertainCommitResolution::NotCommittedBeforeCut)
    }
}

/// Why a restored image remains quarantined.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RestoreQuarantine {
    /// No authoritative reread was available.
    MissingAuthoritativeReread,
    /// The restored durable generation or writer floor is stale.
    StaleWriterFloor,
    /// The restored image claims activation that authoritative state does not have.
    UnexpectedActivationRollback,
    /// The restored activation names a different unit or pointer.
    ActivationUnitMismatch,
}

/// Restore evaluation result.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RestoreDisposition {
    /// Authoritative floors were retained and recovery may proceed forward.
    ForwardRecovered(Box<CutoverDurableState>),
    /// Traffic remains disabled; the image cannot lower or bypass floors.
    Quarantined(RestoreQuarantine),
}

/// Compares a restored image with authoritative state. An activated
/// authoritative floor is never lowered even when the reply or proof stream is
/// missing; absence of reread is quarantine, never rollback.
pub fn evaluate_restore(
    authoritative_reread: Option<&CutoverDurableState>,
    restored: &CutoverDurableState,
) -> RestoreDisposition {
    let Some(authoritative) = authoritative_reread else {
        return RestoreDisposition::Quarantined(RestoreQuarantine::MissingAuthoritativeReread);
    };
    match (authoritative.activation(), restored.activation()) {
        (None, Some(_)) => {
            return RestoreDisposition::Quarantined(
                RestoreQuarantine::UnexpectedActivationRollback,
            );
        }
        (Some(authoritative_activation), Some(restored_activation))
            if authoritative_activation.unit != restored_activation.unit
                || authoritative_activation.policy != restored_activation.policy
                || authoritative_activation.roster_digest != restored_activation.roster_digest
                || authoritative_activation.transition_id != restored_activation.transition_id =>
        {
            return RestoreDisposition::Quarantined(RestoreQuarantine::ActivationUnitMismatch);
        }
        (Some(_), None) => {
            return RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor);
        }
        _ => {}
    }
    if restored.generation() < authoritative.generation()
        || restored.writer_floor() < authoritative.writer_floor()
    {
        return RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor);
    }
    RestoreDisposition::ForwardRecovered(Box::new(authoritative.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use pqvcs_server_foundation::config::Profile;
    use pqvcs_server_foundation::rec_codec::{put_b, Ctx, SignedHeader, TypedId};
    use pqvcs_wire::roster_transition::RosterTransition;
    use pqvcs_wire::signer_roster::Operator;
    use pqvcs_wire_test_support::rec_codec as e;

    const DOMAIN: [u8; 16] = [1; 16];
    const JOURNAL: [u8; 16] = [2; 16];
    const REPO: [u8; 16] = [3; 16];
    const TEAM: [u8; 16] = [9; 16];
    const LOG: [u8; 16] = [7; 16];
    const TARGET: &[u8] = b"target-alpha";
    const ORIGIN: &[u8] = b"log.example/roster";
    const SIGNER: [u8; 48] = [77; 48];
    const POLICY_ID: [u8; 48] = [31; 48];

    fn strict_pk(fill: u8) -> Vec<u8> {
        [e::b(b"ML-DSA-87"), e::b(&vec![fill; 2592])].concat()
    }

    fn composite_pk(pq: u8, traditional: u8) -> Vec<u8> {
        let public = [vec![pq; 2592], vec![traditional; 97]].concat();
        [e::b(b"id-MLDSA87-ECDSA-P384-SHA512"), e::b(&public)].concat()
    }

    fn operator(id: u8, strict_fill: u8, monitor: Vec<u8>) -> Operator {
        Operator {
            id: [id; 16],
            note_keys: vec![vec![id, 0xaa]],
            strict_pk: Some(strict_pk(strict_fill)),
            monitor_pk: monitor,
        }
    }

    fn roster(epoch: u64) -> Roster {
        let rotating = u8::try_from(epoch % 200).unwrap() + 20;
        Roster {
            log: LOG,
            origin: ORIGIN.to_vec(),
            epoch,
            f: 1,
            q: 3,
            operators: vec![
                operator(1, 1, composite_pk(11, 12)),
                operator(2, 2, composite_pk(13, 14)),
                operator(3, 3, strict_pk(15)),
                operator(4, rotating, composite_pk(16, 17)),
            ],
        }
    }

    fn scope() -> RosterEpochScope {
        RosterEpochScope {
            authority_domain: DOMAIN,
            journal: JOURNAL,
            repository: REPO,
            team: TEAM,
            target: TARGET.to_vec(),
            publication_log: LOG,
            origin: ORIGIN.to_vec(),
        }
    }

    fn policy(epoch: u64) -> RosterPolicyPin {
        let fill = u8::try_from(epoch % 200).unwrap() + 40;
        RosterPolicyPin {
            policy_id: POLICY_ID,
            digest: [fill; 48],
            epoch,
        }
    }

    fn strict_profile() -> ProfilePin {
        ProfilePin::new(Profile::Strict, ALG_STRICT.to_vec(), vec![SIGNER]).unwrap()
    }

    fn default_profile() -> ProfilePin {
        ProfilePin::new(
            Profile::Default,
            ALG_COMPOSITE_RFC.to_vec(),
            vec![[0xf5; 48], [0xae; 48]],
        )
        .unwrap()
    }

    fn genesis_path() -> TransitionPathState {
        let roster_bytes = roster(0).encode().unwrap();
        TransitionPathState::genesis_from_roster(
            &roster_bytes,
            scope(),
            policy(7),
            strict_profile(),
        )
        .unwrap()
    }

    fn header() -> SignedHeader {
        SignedHeader {
            profile: Profile::Strict,
            algorithm: ALG_STRICT.to_vec(),
            key_ids: vec![SIGNER],
            profile_offset: 0,
        }
    }

    fn root(fill: u8) -> TypedId {
        TypedId {
            alg: HashAlg::Sha384,
            digest: vec![fill; 48],
        }
    }

    fn build_transition(path: &TransitionPathState) -> RosterTransition {
        let from_epoch = path.current_roster_epoch();
        let to_epoch = from_epoch + 1;
        let next_roster_bytes = roster(to_epoch).encode().unwrap();
        let cut_size = from_epoch + 11;
        RosterTransition {
            header: header(),
            ctx: Ctx {
                domain: DOMAIN,
                journal: JOURNAL,
                repo: Some(REPO),
                target_log: LOG,
                policy_epoch: 7 + to_epoch,
            },
            team: TEAM,
            target: TARGET.to_vec(),
            publication_log: LOG,
            origin: ORIGIN.to_vec(),
            prior_policy_digest: path.current_policy().digest,
            from_epoch,
            from_roster: path.current_roster_digest(),
            previous_transition: path.current_transition_id(),
            to_epoch,
            to_roster: sha384(&next_roster_bytes),
            next_roster_bytes,
            last_old_size: cut_size,
            last_old_root: root(90 + u8::try_from(from_epoch % 20).unwrap()),
            last_old_receipt: [80 + u8::try_from(from_epoch % 20).unwrap(); 48],
        }
    }

    fn frame_package(transition: &RosterTransition, evidence_len: usize) -> Vec<u8> {
        let payload = transition.encode().unwrap();
        let mut out = Vec::new();
        put_b(&mut out, &payload).unwrap();
        put_b(&mut out, ALG_STRICT).unwrap();
        put_b(&mut out, b"valid signature").unwrap();
        put_b(&mut out, &vec![0x42; evidence_len]).unwrap();
        put_b(&mut out, b"policy").unwrap();
        out
    }

    fn next_link(path: &TransitionPathState) -> TransitionLink {
        let transition = build_transition(path);
        let package = frame_package(&transition, 9);
        TransitionLink::from_canonical_package(
            &package,
            policy(7 + transition.to_epoch),
            strict_profile(),
        )
        .unwrap()
    }

    fn append_link(path: &mut TransitionPathState) {
        let link = next_link(path);
        path.record_verified_transition(link).unwrap();
    }

    fn unit(profile: ProfilePin) -> CompatibilityUnitPin {
        let entries = CompatibilityCapability::ALL
            .iter()
            .enumerate()
            .map(|(index, capability)| (*capability, [10 + index as u8; 48]))
            .collect::<Vec<_>>();
        CompatibilityUnitPin::new(profile, &entries).unwrap()
    }

    fn inventory() -> RolloutInventory {
        RolloutInventory::new(vec![
            InventoryEntry {
                instance: [1; 16],
                role: PeerRole::Reader,
            },
            InventoryEntry {
                instance: [2; 16],
                role: PeerRole::Writer,
            },
            InventoryEntry {
                instance: [3; 16],
                role: PeerRole::Worker,
            },
            InventoryEntry {
                instance: [4; 16],
                role: PeerRole::RecoveryImage,
            },
            InventoryEntry {
                instance: [5; 16],
                role: PeerRole::Operator,
            },
        ])
        .unwrap()
    }

    fn all_capabilities() -> BTreeSet<CompatibilityCapability> {
        CompatibilityCapability::ALL.iter().copied().collect()
    }

    fn capability_digests() -> BTreeMap<CompatibilityCapability, [u8; 48]> {
        CompatibilityCapability::ALL
            .iter()
            .enumerate()
            .map(|(index, capability)| (*capability, [10 + index as u8; 48]))
            .collect()
    }

    fn capability_digests_without(
        missing: CompatibilityCapability,
    ) -> BTreeMap<CompatibilityCapability, [u8; 48]> {
        let mut digests = capability_digests();
        digests.remove(&missing);
        digests
    }

    fn report(instance: u8, role: PeerRole, profile: ProfilePin) -> PeerCapabilityReport {
        let sequence = match role {
            PeerRole::Reader => 10,
            PeerRole::Writer => 20,
            PeerRole::Worker => 30,
            PeerRole::RecoveryImage => 40,
            PeerRole::Operator => 50,
        };
        PeerCapabilityReport::new(
            [instance; 16],
            all_capabilities(),
            capability_digests(),
            profile,
            sequence,
            false,
        )
        .unwrap()
    }

    fn full_readiness(profile: ProfilePin) -> ShadowReadiness {
        ShadowReadiness::new(
            vec![
                report(1, PeerRole::Reader, profile.clone()),
                report(2, PeerRole::Writer, profile.clone()),
                report(3, PeerRole::Worker, profile.clone()),
                report(4, PeerRole::RecoveryImage, profile.clone()),
                report(5, PeerRole::Operator, profile),
            ],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap()
    }

    fn cutover_plan(review_fill: u8) -> CutoverPlan {
        CutoverPlan::new(
            unit(strict_profile()),
            ShadowWindow::new(1_000, 1_000 + M8_SHADOW_WINDOW_MAX_MS).unwrap(),
            inventory(),
            PROTECTED_WRITER_VERSION,
            [review_fill; 48],
        )
        .unwrap()
    }

    fn history_floor(strict_native_heads: bool) -> HistoryRetentionFloor {
        HistoryRetentionFloor {
            oldest_policy_epoch: 0,
            oldest_roster_epoch: 0,
            oldest_receipt_sequence: 0,
            strict_native_heads_required: strict_native_heads,
            dependency_kinds: HistoryRetentionFloor::required_dependency_kinds(strict_native_heads),
            export_closure_digest: [77; 48],
            requires_private_key: false,
        }
    }

    fn prepared_state() -> (CutoverDurableState, ShadowReadiness, TransitionPathState) {
        let mut state = CutoverDurableState::new();
        let readiness = full_readiness(strict_profile());
        let plan = cutover_plan(88);
        state.open_shadow(plan, &readiness, 1_000).unwrap();
        state
            .fence_target_for_activation(&readiness, 1_500)
            .unwrap();
        let mut path = genesis_path();
        append_link(&mut path);
        append_link(&mut path);
        (state, readiness, path)
    }

    fn overlap_for(path: &TransitionPathState) -> CheckpointOverlapProof {
        CheckpointOverlapProof {
            prior_anchor_outcome_digest: path.current_outcome_digest(),
            checkpoint_outcome_digest: path.current_outcome_digest(),
            prior_anchor_export_digest: [201; 48],
            checkpoint_export_digest: [202; 48],
            retained_history_digest: path.retained_history_digest(),
        }
    }

    #[test]
    fn m8_cutover_transition_path_bound_checkpoint_overlap_and_reanchor() {
        let mut path = genesis_path();
        for _ in 0..MAX_TRANSITIONS_PER_PATH {
            append_link(&mut path);
        }
        assert_eq!(path.verification_path_len(), 64);
        assert_eq!(path.current_roster_epoch(), 64);

        let refused = next_link(&path);
        let before = path.clone();
        let error = path.record_verified_transition(refused).unwrap_err();
        assert_eq!(error, CutoverError::TransitionChainBound { index: 64 });
        assert_eq!(error.code(), "ERR_TRANSITION_CHAIN_BOUND");
        assert_eq!(path, before);

        let checkpoint = path.checkpoint_pin().unwrap();
        let overlap = overlap_for(&path);
        let verifier = |pin: &TransitionCheckpoint, evidence: &[u8]| {
            evidence == b"checkpoint authority" && nonzero48(&pin.last_transition)
        };
        let installed = path
            .install_checkpoint(&checkpoint, b"checkpoint authority", &verifier, &overlap)
            .unwrap();
        let receipt = path.reanchor(&installed).unwrap();
        assert!(!receipt.inert);
        assert_eq!(receipt.retained_prefixes, 1);
        assert_eq!(path.verification_path_len(), 0);
        assert_eq!(path.retained_prefix_count(), 1);
        assert!(path.history_is_complete_from_genesis());

        let retry = path.reanchor(&installed).unwrap();
        assert!(retry.inert);
        assert_eq!(path.retained_prefix_count(), 1);

        append_link(&mut path);
        assert_eq!(path.verification_path_len(), 1);
        assert_eq!(path.current_roster_epoch(), 65);
        assert!(path.history_is_complete_from_genesis());

        let second_checkpoint = path.checkpoint_pin().unwrap();
        let second_overlap = overlap_for(&path);
        let second_installed = path
            .install_checkpoint(
                &second_checkpoint,
                b"checkpoint authority",
                &verifier,
                &second_overlap,
            )
            .unwrap();
        let second_receipt = path.reanchor(&second_installed).unwrap();
        assert!(!second_receipt.inert);
        assert_eq!(second_receipt.retained_prefixes, 2);
        append_link(&mut path);
        assert_eq!(path.current_roster_epoch(), 66);
        assert_eq!(path.verification_path_len(), 1);
        assert_eq!(path.retained_prefix_count(), 2);
        assert!(path.history_is_complete_from_genesis());
    }

    #[test]
    fn m8_cutover_checkpoint_requires_authority_overlap_and_history() {
        let mut path = genesis_path();
        append_link(&mut path);
        append_link(&mut path);
        let checkpoint = path.checkpoint_pin().unwrap();
        let overlap = overlap_for(&path);
        let accept = |_pin: &TransitionCheckpoint, evidence: &[u8]| evidence == b"authority";
        let reject = |_pin: &TransitionCheckpoint, _evidence: &[u8]| false;

        assert_eq!(
            path.install_checkpoint(&checkpoint, b"authority", &reject, &overlap)
                .unwrap_err(),
            CutoverError::CheckpointAuthorityInvalid
        );
        assert_eq!(
            path.install_checkpoint(&checkpoint, b"", &accept, &overlap)
                .unwrap_err(),
            CutoverError::CheckpointAuthorityInvalid
        );

        let mut bad_overlap = overlap.clone();
        bad_overlap.checkpoint_outcome_digest = [1; 48];
        assert_eq!(
            path.install_checkpoint(&checkpoint, b"authority", &accept, &bad_overlap)
                .unwrap_err(),
            CutoverError::CheckpointOverlapMismatch("outcome-digest")
        );

        let mut truncated_overlap = overlap.clone();
        truncated_overlap.retained_history_digest = [2; 48];
        assert_eq!(
            path.install_checkpoint(&checkpoint, b"authority", &accept, &truncated_overlap)
                .unwrap_err(),
            CutoverError::CheckpointOverlapMismatch("retained-history")
        );

        let mut wrong_checkpoint = checkpoint.clone();
        wrong_checkpoint.roster_digest = [3; 48];
        assert_eq!(
            path.install_checkpoint(&wrong_checkpoint, b"authority", &accept, &overlap)
                .unwrap_err(),
            CutoverError::CheckpointOverlapMismatch("roster-digest")
        );
    }

    #[test]
    fn m8_cutover_candidate_transition_package_ceiling_boundaries() {
        let path = genesis_path();
        let transition = build_transition(&path);
        let base = frame_package(&transition, 9);
        assert!(base.len() < M8_UNIT_TRANSITION_PACKAGE_BYTES);
        let exact_evidence_len = 9 + (M8_UNIT_TRANSITION_PACKAGE_BYTES - base.len());
        let exact = frame_package(&transition, exact_evidence_len);
        assert_eq!(exact.len(), M8_UNIT_TRANSITION_PACKAGE_BYTES);
        let pin = validate_unit_transition_package(&exact).unwrap();
        assert_eq!(pin.bytes(), M8_UNIT_TRANSITION_PACKAGE_BYTES);

        for bytes in [M8_UNIT_TRANSITION_PACKAGE_BYTES + 1, 1_048_576, 1_048_577] {
            let input = vec![0; bytes];
            assert_eq!(
                validate_unit_transition_package(&input).unwrap_err(),
                CutoverError::TransitionPackageTooLarge {
                    bytes,
                    limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
                }
            );
        }
    }

    #[test]
    fn m8_cutover_unit_is_all_or_none_and_profiles_are_exact() {
        let strict_unit = unit(strict_profile());
        assert_eq!(
            CompatibilityCapability::from_wire_id(b"change-proof/v1").unwrap_err(),
            CutoverError::UnknownCapability
        );
        assert!(strict_unit
            .format_digest(CompatibilityCapability::ChangeProofV2)
            .is_some());

        let mut partial_caps = all_capabilities();
        partial_caps.remove(&CompatibilityCapability::ChangeProofV2);
        let partial = PeerCapabilityReport::new(
            [1; 16],
            partial_caps,
            capability_digests_without(CompatibilityCapability::ChangeProofV2),
            strict_profile(),
            10,
            false,
        )
        .unwrap();
        let reports = vec![
            partial,
            report(2, PeerRole::Writer, strict_profile()),
            report(3, PeerRole::Worker, strict_profile()),
            report(4, PeerRole::RecoveryImage, strict_profile()),
            report(5, PeerRole::Operator, strict_profile()),
        ];
        let readiness = ShadowReadiness::new(
            reports,
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        assert_eq!(
            readiness
                .validate_activation(&inventory(), &strict_unit)
                .unwrap_err(),
            CutoverError::MissingCapability(CompatibilityCapability::ChangeProofV2)
        );

        let mut wrong_digests = capability_digests();
        wrong_digests.insert(CompatibilityCapability::ChangeProofV2, [99; 48]);
        let wrong_format = PeerCapabilityReport::new(
            [1; 16],
            all_capabilities(),
            wrong_digests,
            strict_profile(),
            10,
            false,
        )
        .unwrap();
        let wrong_format_readiness = ShadowReadiness::new(
            vec![
                wrong_format,
                report(2, PeerRole::Writer, strict_profile()),
                report(3, PeerRole::Worker, strict_profile()),
                report(4, PeerRole::RecoveryImage, strict_profile()),
                report(5, PeerRole::Operator, strict_profile()),
            ],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        assert_eq!(
            wrong_format_readiness
                .validate_activation(&inventory(), &strict_unit)
                .unwrap_err(),
            CutoverError::CapabilityFormatMismatch(CompatibilityCapability::ChangeProofV2)
        );

        let downgrade = PeerCapabilityReport::new(
            [1; 16],
            all_capabilities(),
            capability_digests(),
            strict_profile(),
            10,
            true,
        )
        .unwrap();
        let readiness = ShadowReadiness::new(
            vec![downgrade],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        assert_eq!(
            readiness
                .validate_activation(&inventory(), &strict_unit)
                .unwrap_err(),
            CutoverError::CapabilityDowngradeNegotiation
        );

        assert!(
            ProfilePin::new(Profile::Strict, ALG_COMPOSITE_RFC.to_vec(), vec![SIGNER],).is_err()
        );
        assert!(ProfilePin::new(
            Profile::Default,
            ALG_COMPOSITE_RFC.to_vec(),
            vec![[0xf5; 48]],
        )
        .is_err());

        let default_unit = unit(default_profile());
        let reversed_profile = ProfilePin::new(
            Profile::Default,
            ALG_COMPOSITE_RFC.to_vec(),
            vec![[0xae; 48], [0xf5; 48]],
        )
        .unwrap();
        let reversed_reader = PeerCapabilityReport::new(
            [1; 16],
            all_capabilities(),
            capability_digests(),
            reversed_profile,
            10,
            false,
        )
        .unwrap();
        let reversed_readiness = ShadowReadiness::new(
            vec![
                reversed_reader,
                report(2, PeerRole::Writer, default_profile()),
                report(3, PeerRole::Worker, default_profile()),
                report(4, PeerRole::RecoveryImage, default_profile()),
                report(5, PeerRole::Operator, default_profile()),
            ],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        assert_eq!(
            reversed_readiness
                .validate_activation(&inventory(), &default_unit)
                .unwrap_err(),
            CutoverError::ProfileMismatch("peer-profile-pin")
        );
        assert_ne!(strict_profile(), default_profile());
    }

    #[test]
    fn m8_cutover_transition_chain_refuses_link_policy_and_cut_mismatch() {
        let mut path = genesis_path();
        append_link(&mut path);
        let base = next_link(&path);

        let mut wrong_previous = base.clone();
        wrong_previous.previous_transition = [1; 48];
        let before = path.clone();
        assert_eq!(
            path.record_verified_transition(wrong_previous).unwrap_err(),
            CutoverError::TransitionChainMismatch("previous-transition")
        );
        assert_eq!(path, before);

        let mut wrong_policy = base.clone();
        wrong_policy.policy.epoch = path.current_policy().epoch;
        assert_eq!(
            path.record_verified_transition(wrong_policy).unwrap_err(),
            CutoverError::TransitionChainMismatch("policy-epoch")
        );
        assert_eq!(path, before);

        let mut regressed_cut = base.clone();
        regressed_cut.cut.last_old_size = 1;
        regressed_cut.continuity_floor = 1;
        assert_eq!(
            path.record_verified_transition(regressed_cut).unwrap_err(),
            CutoverError::TransitionChainMismatch("continuity-floor-regression")
        );
        assert_eq!(path, before);

        let mut wrong_roster = base.clone();
        wrong_roster.from_roster = [2; 48];
        assert_eq!(
            path.record_verified_transition(wrong_roster).unwrap_err(),
            CutoverError::TransitionChainMismatch("from-roster")
        );
        assert_eq!(path, before);

        let mut oversized = base;
        oversized.package_len = M8_UNIT_TRANSITION_PACKAGE_BYTES + 1;
        assert_eq!(
            path.record_verified_transition(oversized).unwrap_err(),
            CutoverError::TransitionPackageTooLarge {
                bytes: M8_UNIT_TRANSITION_PACKAGE_BYTES + 1,
                limit: M8_UNIT_TRANSITION_PACKAGE_BYTES,
            }
        );
        assert_eq!(path, before);
    }

    #[test]
    fn m8_cutover_cross_profile_rotation_is_refused() {
        let mut path = genesis_path();
        let transition = build_transition(&path);
        let package = frame_package(&transition, 9);
        let wrong_profile_link =
            TransitionLink::from_canonical_package(&package, policy(8), default_profile()).unwrap();
        assert_eq!(
            path.record_verified_transition(wrong_profile_link)
                .unwrap_err(),
            CutoverError::ProfileMismatch("cross-profile-rotation")
        );
        assert_eq!(path.verification_path_len(), 0);
    }

    #[test]
    fn m8_cutover_readers_first_laggard_deadline_and_reviewed_retry() {
        let plan = cutover_plan(55);
        let mut reports = vec![
            PeerCapabilityReport::new(
                [1; 16],
                all_capabilities(),
                capability_digests(),
                strict_profile(),
                20,
                false,
            )
            .unwrap(),
            PeerCapabilityReport::new(
                [2; 16],
                all_capabilities(),
                capability_digests(),
                strict_profile(),
                10,
                false,
            )
            .unwrap(),
        ];
        reports.extend([
            report(3, PeerRole::Worker, strict_profile()),
            report(4, PeerRole::RecoveryImage, strict_profile()),
            report(5, PeerRole::Operator, strict_profile()),
        ]);
        let writer_first = ShadowReadiness::new(
            reports,
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        let mut state = CutoverDurableState::new();
        assert_eq!(
            state
                .open_shadow(plan.clone(), &writer_first, 1_000)
                .unwrap_err(),
            CutoverError::ReadersNotFirst
        );

        assert!(ShadowWindow::new(0, M8_SHADOW_WINDOW_MAX_MS).is_ok());
        assert_eq!(
            ShadowWindow::new(0, M8_SHADOW_WINDOW_MAX_MS + 1).unwrap_err(),
            CutoverError::ShadowWindowInvalid("window-too-long")
        );

        let readers_only = ShadowReadiness::new(
            vec![report(1, PeerRole::Reader, strict_profile())],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        state
            .open_shadow(plan.clone(), &readers_only, 1_000)
            .unwrap();
        assert_eq!(
            state
                .validate_activation_readiness(&readers_only, 1_500)
                .unwrap_err(),
            CutoverError::InventoryIncomplete("activation-peer")
        );
        assert!(state
            .validate_activation_readiness(
                &full_readiness(strict_profile()),
                plan.window().deadline_ms() - 1,
            )
            .is_ok());
        assert_eq!(
            state
                .validate_activation_readiness(
                    &full_readiness(strict_profile()),
                    plan.window().deadline_ms(),
                )
                .unwrap_err(),
            CutoverError::ShadowWindowExpired
        );
        assert_eq!(
            state
                .fence_target_for_activation(&readers_only, plan.window().deadline_ms())
                .unwrap_err(),
            CutoverError::ShadowWindowExpired
        );
        state
            .abort_shadow(AbortReason::DeadlineExceeded, plan.window().deadline_ms())
            .unwrap();
        assert_eq!(state.phase(), CutoverPhase::Aborted);
        assert_eq!(state.writer_floor(), LEGACY_WRITER_VERSION);

        let extended_same_review = CutoverPlan::new(
            unit(strict_profile()),
            ShadowWindow::new(1_001, 1_001 + M8_SHADOW_WINDOW_MAX_MS).unwrap(),
            inventory(),
            PROTECTED_WRITER_VERSION,
            [55; 48],
        )
        .unwrap();
        assert_eq!(
            state
                .open_shadow(extended_same_review, &readers_only, 1_000)
                .unwrap_err(),
            CutoverError::ShadowAttemptFinalized
        );

        let new_review = cutover_plan(56);
        state.open_shadow(new_review, &readers_only, 1_000).unwrap();
        assert_eq!(state.phase(), CutoverPhase::Shadow);
    }

    #[test]
    fn m8_cutover_shadow_admits_mixed_readers_but_blocks_nonreader_leapfrog() {
        let control =
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap());
        let no_ready_readers = ShadowReadiness::new(Vec::new(), true, control).unwrap();
        let mut mixed = CutoverDurableState::new();
        mixed
            .open_shadow(cutover_plan(57), &no_ready_readers, 1_000)
            .unwrap();
        assert_eq!(mixed.phase(), CutoverPhase::Shadow);
        assert_eq!(
            mixed
                .validate_activation_readiness(&no_ready_readers, 1_500)
                .unwrap_err(),
            CutoverError::InventoryIncomplete("activation-peer")
        );

        let writer_without_reader = ShadowReadiness::new(
            vec![report(2, PeerRole::Writer, strict_profile())],
            true,
            control,
        )
        .unwrap();
        let mut leapfrog = CutoverDurableState::new();
        assert_eq!(
            leapfrog
                .open_shadow(cutover_plan(58), &writer_without_reader, 1_000)
                .unwrap_err(),
            CutoverError::ReadersNotFirst
        );
    }

    #[test]
    fn m8_cutover_finalized_review_digest_cannot_be_reused_after_later_attempt() {
        let control =
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap());
        let readiness = ShadowReadiness::new(Vec::new(), true, control).unwrap();
        let mut state = CutoverDurableState::new();
        state
            .open_shadow(cutover_plan(60), &readiness, 1_000)
            .unwrap();
        state.abort_shadow(AbortReason::ManualAbort, 1_100).unwrap();
        state
            .open_shadow(cutover_plan(61), &readiness, 1_000)
            .unwrap();
        state.abort_shadow(AbortReason::ManualAbort, 1_100).unwrap();
        assert_eq!(
            state
                .open_shadow(cutover_plan(60), &readiness, 1_000)
                .unwrap_err(),
            CutoverError::ShadowAttemptFinalized
        );
    }

    #[test]
    fn m8_cutover_shadow_reads_are_readers_first_and_writes_stay_pre_cut() {
        let plan = cutover_plan(66);
        let readiness = full_readiness(strict_profile());
        let mut state = CutoverDurableState::new();
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::LegacyV1,
                        writer_version: LEGACY_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap(),
            WriteAdmission::LegacyPreCut
        );
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::ProtectedV2,
                        writer_version: PROTECTED_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::ActivationNotReady("compatibility-unit-inactive")
        );

        state.open_shadow(plan, &readiness, 1_000).unwrap();
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::LegacyV1,
                        writer_version: LEGACY_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap(),
            WriteAdmission::LegacyPreCut
        );
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::ProtectedV2,
                        writer_version: PROTECTED_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::ShadowWriteDenied
        );
        assert_eq!(
            state
                .admit_read(ReadClass::HistoricalV1, None, 1_200)
                .unwrap(),
            ReadAdmission::HistoricalV1
        );

        let mut caps = all_capabilities();
        caps.remove(&CompatibilityCapability::WitnessEvidenceV1);
        let partial_reader = PeerCapabilityReport::new(
            [1; 16],
            caps,
            capability_digests_without(CompatibilityCapability::WitnessEvidenceV1),
            strict_profile(),
            10,
            false,
        )
        .unwrap();
        assert_eq!(
            state
                .admit_read(ReadClass::HistoricalV1, Some(&partial_reader), 1_200)
                .unwrap(),
            ReadAdmission::HistoricalV1
        );
        assert_eq!(
            state
                .admit_read(ReadClass::ProtectedV2, Some(&partial_reader), 1_200)
                .unwrap_err(),
            CutoverError::MissingCapability(CompatibilityCapability::WitnessEvidenceV1)
        );
        let full_reader = report(1, PeerRole::Reader, strict_profile());
        assert_eq!(
            state
                .admit_read(ReadClass::ProtectedV2, Some(&full_reader), 1_200)
                .unwrap(),
            ReadAdmission::ShadowV2
        );
    }

    #[test]
    fn m8_cutover_failed_partial_peer_and_conflicting_cas_leave_state_unchanged() {
        let (mut state, readiness, path) = prepared_state();
        let before = state.clone();

        let mut caps = all_capabilities();
        caps.remove(&CompatibilityCapability::HostedPolicyReleaseV2);
        let partial_reader = PeerCapabilityReport::new(
            [1; 16],
            caps,
            capability_digests_without(CompatibilityCapability::HostedPolicyReleaseV2),
            strict_profile(),
            10,
            false,
        )
        .unwrap();
        let bad_readiness = ShadowReadiness::new(
            vec![
                partial_reader,
                report(2, PeerRole::Writer, strict_profile()),
                report(3, PeerRole::Worker, strict_profile()),
                report(4, PeerRole::RecoveryImage, strict_profile()),
                report(5, PeerRole::Operator, strict_profile()),
            ],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Matching, [99; 48]).unwrap()),
        )
        .unwrap();
        assert!(state
            .commit_activation(
                &bad_readiness,
                &path,
                &history_floor(true),
                &[PendingIntent::resolved([44; 48])],
                1_600,
                state.generation(),
            )
            .is_err());
        assert_eq!(state, before);

        assert_eq!(
            state
                .commit_activation(
                    &readiness,
                    &path,
                    &history_floor(true),
                    &[],
                    1_600,
                    state.generation() + 10,
                )
                .unwrap_err(),
            CutoverError::ActivationCasConflict {
                expected: before.generation() + 10,
                actual: before.generation(),
            }
        );
        assert_eq!(state, before);

        assert_eq!(
            state
                .commit_activation(
                    &readiness,
                    &path,
                    &history_floor(true),
                    &[PendingIntent::unresolved([45; 48])],
                    1_600,
                    state.generation(),
                )
                .unwrap_err(),
            CutoverError::PendingIntentUnresolved
        );
        assert_eq!(state, before);
    }

    #[test]
    fn m8_cutover_exact_drain_fence_retry_is_inert_even_after_deadline() {
        let mut state = CutoverDurableState::new();
        let readiness = full_readiness(strict_profile());
        let plan = cutover_plan(67);
        let deadline = plan.window().deadline_ms();
        state.open_shadow(plan, &readiness, 1_000).unwrap();
        let first = state
            .fence_target_for_activation(&readiness, 1_500)
            .unwrap();
        assert!(!first.inert);
        let retry = state
            .fence_target_for_activation(&readiness, deadline)
            .unwrap();
        assert!(retry.inert);
        assert_eq!(retry.generation, first.generation);
        assert_eq!(state.phase(), CutoverPhase::Draining);
    }

    #[test]
    fn m8_cutover_divergent_shadow_control_cannot_activate() {
        let (mut state, _readiness, path) = prepared_state();
        let divergent = ShadowReadiness::new(
            vec![
                report(1, PeerRole::Reader, strict_profile()),
                report(2, PeerRole::Writer, strict_profile()),
                report(3, PeerRole::Worker, strict_profile()),
                report(4, PeerRole::RecoveryImage, strict_profile()),
                report(5, PeerRole::Operator, strict_profile()),
            ],
            true,
            Some(ShadowControlComparison::new(ShadowControlOutcome::Divergent, [98; 48]).unwrap()),
        )
        .unwrap();
        let before = state.clone();
        assert_eq!(
            state
                .commit_activation(
                    &divergent,
                    &path,
                    &history_floor(true),
                    &[],
                    1_600,
                    state.generation(),
                )
                .unwrap_err(),
            CutoverError::ActivationNotReady("shadow-control-divergence")
        );
        assert_eq!(state, before);
    }

    #[test]
    fn m8_cutover_activation_commit_is_atomic_irreversible_and_fences_writers() {
        let (mut state, readiness, path) = prepared_state();
        assert_eq!(state.phase(), CutoverPhase::Draining);
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::LegacyV1,
                        writer_version: LEGACY_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::TargetDrainFence
        );

        let expected_generation = state.generation();
        let record = state
            .commit_activation(
                &readiness,
                &path,
                &history_floor(true),
                &[PendingIntent::resolved([44; 48])],
                1_600,
                expected_generation,
            )
            .unwrap();
        assert_eq!(record.activation_generation, expected_generation + 1);
        assert_eq!(record.minimum_writer_version, PROTECTED_WRITER_VERSION);
        assert_eq!(record.policy, path.current_policy());
        assert_eq!(record.roster_epoch, path.current_roster_epoch());
        assert_eq!(record.roster_digest, path.current_roster_digest());
        assert_eq!(record.transition_id, path.current_transition_id());
        assert_eq!(record.cut, path.current_cut().cloned());
        assert_eq!(state.phase(), CutoverPhase::Activated);
        assert_eq!(state.writer_floor(), PROTECTED_WRITER_VERSION);
        assert_eq!(state.activation(), Some(&record));

        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::LegacyV1,
                        writer_version: LEGACY_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::WriterFloorViolation {
                floor: PROTECTED_WRITER_VERSION,
                writer: LEGACY_WRITER_VERSION,
            }
        );
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::ProtectedV2,
                        writer_version: LEGACY_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::WriterFloorViolation {
                floor: PROTECTED_WRITER_VERSION,
                writer: LEGACY_WRITER_VERSION,
            }
        );
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::ProtectedV2,
                        writer_version: PROTECTED_WRITER_VERSION,
                        source_generation: record.activation_generation - 1,
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::StaleWriterGeneration {
                floor_generation: record.activation_generation,
                offered_generation: record.activation_generation - 1,
            }
        );
        let mut writer_caps = all_capabilities();
        writer_caps.remove(&CompatibilityCapability::ChangeProofV2);
        let partial_writer = PeerCapabilityReport::new(
            [2; 16],
            writer_caps,
            capability_digests_without(CompatibilityCapability::ChangeProofV2),
            strict_profile(),
            20,
            false,
        )
        .unwrap();
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::ProtectedV2,
                        writer_version: PROTECTED_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    Some(&partial_writer)
                )
                .unwrap_err(),
            CutoverError::MissingCapability(CompatibilityCapability::ChangeProofV2)
        );
        let full_writer = report(2, PeerRole::Writer, strict_profile());
        assert_eq!(
            state
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::ProtectedV2,
                        writer_version: PROTECTED_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    Some(&full_writer)
                )
                .unwrap(),
            WriteAdmission::ProtectedActivated
        );
        assert_eq!(
            state
                .admit_read(ReadClass::HistoricalV1, None, 1_700)
                .unwrap(),
            ReadAdmission::HistoricalV1
        );
        assert_eq!(
            state
                .admit_write(&WriteRequest::ExactCompletedRetry, None)
                .unwrap(),
            WriteAdmission::ExactRetryReadOnly
        );
        assert!(matches!(
            state.rollback_decision(),
            RollbackDecision::ForwardOnlyRequired {
                activation_generation
            } if activation_generation == record.activation_generation
        ));

        let restarted = state.clone();
        assert_eq!(
            restarted
                .admit_write(
                    &WriteRequest::New {
                        class: WriteClass::LegacyV1,
                        writer_version: LEGACY_WRITER_VERSION,
                        source_generation: state.generation(),
                    },
                    None
                )
                .unwrap_err(),
            CutoverError::WriterFloorViolation {
                floor: PROTECTED_WRITER_VERSION,
                writer: LEGACY_WRITER_VERSION,
            }
        );
    }

    #[test]
    fn m8_cutover_history_floor_requires_public_genesis_closure() {
        let (mut state, readiness, path) = prepared_state();
        let mut truncated = history_floor(true);
        truncated.oldest_receipt_sequence = 3;
        let before = state.clone();
        assert_eq!(
            state
                .commit_activation(
                    &readiness,
                    &path,
                    &truncated,
                    &[],
                    1_600,
                    state.generation(),
                )
                .unwrap_err(),
            CutoverError::HistoryTruncated("genesis-floor")
        );
        assert_eq!(state, before);

        let mut private = history_floor(true);
        private.requires_private_key = true;
        assert_eq!(
            state
                .commit_activation(&readiness, &path, &private, &[], 1_600, state.generation(),)
                .unwrap_err(),
            CutoverError::PrivateKeyRetentionRequired
        );
        assert_eq!(state, before);

        let mut missing_strict = history_floor(true);
        missing_strict
            .dependency_kinds
            .remove(&EvidenceKind::StrictItem);
        assert_eq!(
            state
                .commit_activation(
                    &readiness,
                    &path,
                    &missing_strict,
                    &[],
                    1_600,
                    state.generation(),
                )
                .unwrap_err(),
            CutoverError::HistoryTruncated("dependency-kinds")
        );
    }

    #[test]
    fn m8_cutover_restore_and_uncertain_commit_are_forward_only() {
        let (mut state, readiness, path) = prepared_state();
        let pre_commit = state.clone();
        state
            .commit_activation(
                &readiness,
                &path,
                &history_floor(true),
                &[],
                1_600,
                state.generation(),
            )
            .unwrap();

        assert_eq!(
            resolve_uncertain_commit(None).unwrap_err(),
            CutoverError::MissingAuthoritativeReread
        );
        assert!(matches!(
            resolve_uncertain_commit(Some(&state)).unwrap(),
            UncertainCommitResolution::ActivatedForwardOnly(_)
        ));
        assert!(matches!(
            resolve_uncertain_commit(Some(&pre_commit)).unwrap(),
            UncertainCommitResolution::NotCommittedBeforeCut
        ));

        assert_eq!(
            evaluate_restore(None, &state),
            RestoreDisposition::Quarantined(RestoreQuarantine::MissingAuthoritativeReread)
        );
        assert_eq!(
            evaluate_restore(Some(&state), &pre_commit),
            RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor)
        );
        let mut missing_activation = state.clone();
        missing_activation.activation = None;
        assert_eq!(
            evaluate_restore(Some(&state), &missing_activation),
            RestoreDisposition::Quarantined(RestoreQuarantine::StaleWriterFloor)
        );
        assert_eq!(
            evaluate_restore(Some(&pre_commit), &state),
            RestoreDisposition::Quarantined(RestoreQuarantine::UnexpectedActivationRollback)
        );
        assert_eq!(
            evaluate_restore(Some(&state), &state),
            RestoreDisposition::ForwardRecovered(Box::new(state.clone()))
        );
    }
}
