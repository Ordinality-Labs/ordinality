//! `pqvcs/authority-event/v1`: the authority journal event (task 1.10).
//!
//! Grammar from `docs/m4/approved-wire-table.md` section 1.10. The decoder
//! reads the common prefix `tag || U(type) || D(domain) || U(seq) ||
//! B(prevHeaderHash)` and then the body for the closed `type` discriminant.
//! Type 9 (MultiRepoBatchAccepted) is reserved and always refused.
//!
//! Choices this module makes where the table is silent:
//! - `logProfile` and `rootProfile` hold the profile ID bytes
//!   (`pqvcs-profile-default-v1` / `pqvcs-profile-strict-v1`). An unknown ID
//!   is `InvalidValue`; a known profile outside the enabled set is
//!   `NotEnabled`, so an inactive profile never gets authoritative admission.
//! - Digest fields written as `B` (H(x), heads, refs) must be 48 or 64 bytes.
//! - `initialRepoPolicy`, `publicationOrigin`, typed public keys, the
//!   binding payload, the receipt envelope and signature packages stay opaque
//!   `B` here; their own formats have their own tasks.
//!
//! This is a sans-I/O decoder: it computes no hashes, checks no signatures and
//! touches no state, so a refusal cannot change durable state.

use pqvcs_server_foundation::config::{Profile, ProfileSet};
use pqvcs_server_foundation::wire::{profile_from_id, Reader, WireError, WireErrorKind};

/// Exact tag including its NUL (25 bytes).
pub const TAG: &[u8] = b"pqvcs/authority-event/v1\0";
/// Largest accepted payload (rule W1).
pub const MAX_PAYLOAD_BYTES: usize = 1_048_568;
/// Offset of the last byte of `type`.
pub const TYPE_DECISIVE_OFFSET: usize = 32;
/// Offset of the last byte of `seq`.
pub const SEQ_DECISIVE_OFFSET: usize = 60;

/// The closed `type` discriminant.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum EventType {
    /// 0.
    AuthorityGenesis,
    /// 1.
    IdentityCommitted,
    /// 2.
    RepoAccepted,
    /// 3.
    ArtifactAccepted,
    /// 4.
    PolicyCommitted,
    /// 5.
    RedactionCommitted,
    /// 6.
    LegalHoldCommitted,
    /// 7.
    LogKeyLifecycle,
    /// 8.
    RepoBound,
    /// 10.
    IssuanceSealed,
    /// 11.
    RootActivated,
    /// 12.
    StopDisposition,
}

impl EventType {
    /// Maps a wire value. 9 is reserved and anything above 12 is unknown.
    pub const fn from_u64(value: u64) -> Option<Self> {
        Some(match value {
            0 => Self::AuthorityGenesis,
            1 => Self::IdentityCommitted,
            2 => Self::RepoAccepted,
            3 => Self::ArtifactAccepted,
            4 => Self::PolicyCommitted,
            5 => Self::RedactionCommitted,
            6 => Self::LegalHoldCommitted,
            7 => Self::LogKeyLifecycle,
            8 => Self::RepoBound,
            10 => Self::IssuanceSealed,
            11 => Self::RootActivated,
            12 => Self::StopDisposition,
            _ => return None,
        })
    }
}

/// A decoded authority event.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorityEvent {
    /// Event type.
    pub event_type: EventType,
    /// Authority domain.
    pub domain: [u8; 16],
    /// Journal sequence; 0 only for genesis.
    pub seq: u64,
    /// Prior header digest; empty at genesis.
    pub prev_header_hash: Vec<u8>,
    /// Typed body.
    pub body: Body,
}

/// The body selected by `type`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// Type 0.
    Genesis(Box<Genesis>),
    /// Types 1, 2, 3, 5 and 6.
    Projection(Box<ProjectionBody>),
    /// Type 4.
    Policy(PolicyBody),
    /// Type 7.
    LogKeyLifecycle(LogKeyLifecycle),
    /// Type 8.
    RepoBound {
        /// Journal log.
        journal: [u8; 16],
        /// Opaque repo-binding/v1 bytes.
        binding_payload: Vec<u8>,
        /// SHA-384 of the detached package list.
        auth_digest: [u8; 48],
    },
    /// Type 10.
    IssuanceSealed {
        /// Sequence of the sealed land event (= seq - 1).
        land_seq: u64,
        /// Opaque envelope/v2 bytes.
        receipt_envelope: Vec<u8>,
    },
    /// Type 11.
    RootActivated(Box<RootActivated>),
    /// Type 12.
    StopDisposition(Box<StopDisposition>),
}

/// Type 0 body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Genesis {
    /// Journal log.
    pub journal_log: [u8; 16],
    /// Identity log, distinct from the journal.
    pub identity_log: [u8; 16],
    /// Log profile.
    pub log_profile: Profile,
    /// Native hash, `sha384` or `sha512`.
    pub native_hash: Vec<u8>,
    /// Root profile.
    pub root_profile: Profile,
    /// Root algorithm ID.
    pub root_algorithm: Vec<u8>,
    /// Root public key bytes.
    pub root_key_bytes: Vec<u8>,
    /// Root Key_ID.
    pub root_key_id: [u8; 48],
    /// Region tag.
    pub region_tag: Vec<u8>,
    /// Recovery policy.
    pub recovery: RecoveryPolicy,
    /// Opaque policy/v1 bytes at epoch 0.
    pub initial_repo_policy: Vec<u8>,
    /// Sorted distinct bootstrap certificate payload IDs.
    pub bootstrap_certs: Vec<[u8; 48]>,
    /// Opaque publication origin.
    pub publication_origin: Vec<u8>,
    /// SHA-384 of the pinned roster.
    pub witness_policy_digest: [u8; 48],
    /// Always 2.
    pub min_auth_write_version: u64,
    /// Legacy cuts sorted by (kind, log).
    pub legacy_cuts: Vec<LegacyCut>,
    /// Bootstrap close time.
    pub closed_at_ms: u64,
    /// Initial owner account.
    pub initial_owner: [u8; 16],
    /// Proposer Key_ID.
    pub proposer_key: [u8; 48],
    /// Proposer typed key algorithm.
    pub proposer_alg: Vec<u8>,
    /// Proposer typed key public bytes.
    pub proposer_public: Vec<u8>,
    /// Always 0.
    pub roster_epoch: u64,
    /// Witness roster.
    pub roster: Roster,
    /// 1 native-A or 2 native-B.
    pub storage_role: u64,
}

/// One legacy cut.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LegacyCut {
    /// Log kind 1..4.
    pub kind: u64,
    /// Log ID.
    pub log: [u8; 16],
    /// Cut size.
    pub size: u64,
    /// Root `ID` (algorithm, digest).
    pub root: (Vec<u8>, Vec<u8>),
    /// Policy digest.
    pub policy_digest: [u8; 48],
    /// SHA-384 of the checkpoint payload.
    pub checkpoint_digest: [u8; 48],
    /// Certificate payload ID.
    pub cert_payload_id: [u8; 48],
}

/// Recovery bytes inside `B(recoveryPolicy)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RecoveryPolicy {
    /// 1 personal, 2 managed.
    pub mode: u64,
    /// Approval threshold.
    pub threshold: u64,
    /// 0 or 1; 1 when managed.
    pub admin_required_at_enroll: u64,
    /// Admins `(account, typedPK)` sorted by account.
    pub admins: Vec<([u8; 16], Vec<u8>)>,
    /// Personal recovery key; empty when managed.
    pub personal_recovery_typed_pk: Vec<u8>,
    /// Notice key.
    pub notice_typed_pk: Vec<u8>,
}

/// Roster bytes inside `B(roster)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Roster {
    /// Publication log.
    pub publication_log: [u8; 16],
    /// Opaque origin.
    pub origin: Vec<u8>,
    /// Roster epoch.
    pub epoch: u64,
    /// Fault bound.
    pub f: u64,
    /// Quorum.
    pub q: u64,
    /// Operators sorted by ID.
    pub operators: Vec<Operator>,
}

/// One roster operator.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Operator {
    /// Operator ID.
    pub id: [u8; 16],
    /// Sorted distinct note verifier keys.
    pub note_verifier_keys: Vec<Vec<u8>>,
    /// Strict typed key; empty when inactive.
    pub strict_typed_pk: Vec<u8>,
    /// Monitor typed key.
    pub monitor_typed_pk: Vec<u8>,
}

/// Projection body PB (types 1, 2, 3, 5, 6 and repo-scope type 4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectionBody {
    /// Journal log.
    pub journal_log: [u8; 16],
    /// Request ID.
    pub request: [u8; 16],
    /// Primary signer key; zero for generated output.
    pub actor: [u8; 48],
    /// H(subject payload).
    pub candidate: Vec<u8>,
    /// Owning repo, zero for domain/identity targets.
    pub repo: [u8; 16],
    /// Expected head.
    pub expected_head: Vec<u8>,
    /// New head.
    pub new_head: Vec<u8>,
    /// Next projected-log position.
    pub repo_index: u64,
    /// Accepted envelope digest.
    pub envelope_digest: Vec<u8>,
    /// Identity size.
    pub identity_size: u64,
    /// Identity root.
    pub identity_root: Vec<u8>,
    /// H(prior policy).
    pub policy: Vec<u8>,
    /// H(decision tuple).
    pub decision: Vec<u8>,
    /// H(evidence set).
    pub evidence_set: Vec<u8>,
    /// H(object closure).
    pub object_closure: Vec<u8>,
    /// Witness policy digest.
    pub witness_policy: [u8; 48],
    /// Stamp.
    pub stamp: u64,
}

/// Type 4 body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyBody {
    /// Scope 1: repo policy, projection body.
    Repo(Box<ProjectionBody>),
    /// Scope 0: domain policy.
    Domain {
        /// Journal log.
        journal: [u8; 16],
        /// Opaque policy payload.
        policy_payload: Vec<u8>,
        /// Package-list digest.
        auth_digest: [u8; 48],
    },
}

/// Type 7 body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LogKeyLifecycle {
    /// Journal log.
    pub journal: [u8; 16],
    /// 1..4.
    pub op: u64,
    /// Exact log; zero for cohort ops 3 and 4.
    pub log: [u8; 16],
    /// Log kind 1..4.
    pub kind: u64,
    /// Certificate payload ID.
    pub cert: [u8; 48],
    /// Certificate epoch.
    pub epoch: u64,
    /// Previous certificate; empty at epoch 0.
    pub prev_cert: Vec<u8>,
    /// Package-list digest.
    pub auth_digest: [u8; 48],
}

/// A root signature package `B(alg) || B(index) || B(sig)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootPackage {
    /// Algorithm.
    pub alg: Vec<u8>,
    /// HSS index, or empty.
    pub index: Vec<u8>,
    /// Signature.
    pub sig: Vec<u8>,
}

/// Type 11 body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RootActivated {
    /// Journal log.
    pub journal: [u8; 16],
    /// Old root Key_ID.
    pub old_root: [u8; 48],
    /// New root algorithm.
    pub new_alg: Vec<u8>,
    /// New root key.
    pub new_key: Vec<u8>,
    /// New root Key_ID.
    pub new_root: [u8; 48],
    /// Next epoch.
    pub next_epoch: u64,
    /// Last witnessed journal head `ID`.
    pub last_witnessed_j: (Vec<u8>, Vec<u8>),
    /// Region.
    pub region: Vec<u8>,
    /// Old root signature.
    pub old_root_package: RootPackage,
    /// New root signature.
    pub new_root_package: RootPackage,
    /// Package-list digest.
    pub auth_digest: [u8; 48],
}

/// Type 12 body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StopDisposition {
    /// Journal log.
    pub journal: [u8; 16],
    /// Account.
    pub account: [u8; 16],
    /// Lineage.
    pub lineage: [u8; 16],
    /// Stop payload ID.
    pub stop_payload: (Vec<u8>, Vec<u8>),
    /// Issuing journal head ID.
    pub issue_j_head: (Vec<u8>, Vec<u8>),
    /// Issue cut.
    pub issue_cut: u64,
    /// Expected stop generation.
    pub expected: u64,
    /// 1 installed, 2 superseded, 3 issuer disqualified.
    pub outcome: u64,
    /// Cause sequence.
    pub cause_seq: u64,
    /// Cause header ID.
    pub cause_header: (Vec<u8>, Vec<u8>),
    /// Policy ID.
    pub policy: (Vec<u8>, Vec<u8>),
}

fn invalid(r: &Reader<'_>, field: &'static str) -> WireError {
    r.bad(WireErrorKind::InvalidValue, field)
}

fn profile(
    r: &mut Reader<'_>,
    enabled: &ProfileSet,
    field: &'static str,
) -> Result<Profile, WireError> {
    let id = r.b(field)?;
    let profile = profile_from_id(id).ok_or_else(|| invalid(r, field))?;
    if enabled.contains(profile) {
        Ok(profile)
    } else {
        Err(r.bad(WireErrorKind::NotEnabled, field))
    }
}

fn in_range(
    r: &Reader<'_>,
    value: u64,
    lo: u64,
    hi: u64,
    field: &'static str,
) -> Result<u64, WireError> {
    if (lo..=hi).contains(&value) {
        Ok(value)
    } else {
        Err(invalid(r, field))
    }
}

fn nested<'a>(r: &mut Reader<'a>, field: &'static str) -> Result<Reader<'a>, WireError> {
    let bytes = r.b(field)?;
    Ok(Reader::nested(bytes, r.last_content()))
}

fn region_ok(bytes: &[u8]) -> bool {
    (2..=32).contains(&bytes.len())
        && bytes
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
}

/// Decodes one authority-event payload (without its journal frame).
///
/// `enabled` is the set of profiles active for this domain; a genesis naming
/// any other profile is refused with `NotEnabled`.
pub fn decode(bytes: &[u8], enabled: &ProfileSet) -> Result<AuthorityEvent, WireError> {
    if bytes.len() > MAX_PAYLOAD_BYTES {
        return Err(Reader::err_at(WireErrorKind::Malformed, "payload", 0));
    }
    let mut r = Reader::new(bytes);
    r.tag(TAG)?;
    let raw_type = r.u("type")?;
    let event_type = EventType::from_u64(raw_type).ok_or_else(|| invalid(&r, "type"))?;
    let domain = r.d("domain")?;
    let seq = r.u("seq")?;
    if (seq == 0) != (event_type == EventType::AuthorityGenesis) {
        return Err(invalid(&r, "seq"));
    }
    let prev = r.b("prevHeaderHash")?;
    let prev_ok = if seq == 0 {
        prev.is_empty()
    } else {
        prev.len() == 48 || prev.len() == 64
    };
    if !prev_ok {
        return Err(invalid(&r, "prevHeaderHash"));
    }
    let prev_header_hash = prev.to_vec();
    let body = match event_type {
        EventType::AuthorityGenesis => Body::Genesis(Box::new(genesis(&mut r, enabled)?)),
        EventType::IdentityCommitted
        | EventType::RepoAccepted
        | EventType::ArtifactAccepted
        | EventType::RedactionCommitted
        | EventType::LegalHoldCommitted => Body::Projection(Box::new(projection(
            &mut r,
            event_type == EventType::RepoAccepted,
        )?)),
        EventType::PolicyCommitted => Body::Policy(policy(&mut r)?),
        EventType::LogKeyLifecycle => Body::LogKeyLifecycle(log_key_lifecycle(&mut r)?),
        EventType::RepoBound => Body::RepoBound {
            journal: r.d("J")?,
            binding_payload: r.b("bindingPayload")?.to_vec(),
            auth_digest: r.k("authDigest")?,
        },
        EventType::IssuanceSealed => {
            let land_seq = r.u("landSeq")?;
            if seq.checked_sub(1) != Some(land_seq) {
                return Err(r.bad(WireErrorKind::NonAdjacentSeal, "landSeq"));
            }
            let envelope = r.b("receiptEnvelope")?;
            if envelope.is_empty() {
                return Err(invalid(&r, "receiptEnvelope"));
            }
            Body::IssuanceSealed {
                land_seq,
                receipt_envelope: envelope.to_vec(),
            }
        }
        EventType::RootActivated => Body::RootActivated(Box::new(root_activated(&mut r, domain)?)),
        EventType::StopDisposition => Body::StopDisposition(Box::new(stop_disposition(&mut r)?)),
    };
    r.finish()?;
    Ok(AuthorityEvent {
        event_type,
        domain,
        seq,
        prev_header_hash,
        body,
    })
}

fn genesis(r: &mut Reader<'_>, enabled: &ProfileSet) -> Result<Genesis, WireError> {
    let journal_log = r.d("journalLog")?;
    let identity_log = r.d("identityLog")?;
    if identity_log == journal_log {
        return Err(invalid(r, "identityLog"));
    }
    let log_profile = profile(r, enabled, "logProfile")?;
    let native_hash = r.b("nativeHash")?;
    if native_hash != b"sha384" && native_hash != b"sha512" {
        return Err(invalid(r, "nativeHash"));
    }
    let native_hash = native_hash.to_vec();
    let root_profile = profile(r, enabled, "rootProfile")?;
    let root_algorithm = r.b("rootAlgorithm")?;
    if root_algorithm.is_empty() {
        return Err(invalid(r, "rootAlgorithm"));
    }
    let root_algorithm = root_algorithm.to_vec();
    let root_key_bytes = r.b("rootKeyBytes")?;
    if root_key_bytes.is_empty() {
        return Err(invalid(r, "rootKeyBytes"));
    }
    let root_key_bytes = root_key_bytes.to_vec();
    let root_key_id = r.k("rootKeyID")?;
    let region_tag = r.b("regionTag")?;
    if !region_ok(region_tag) {
        return Err(invalid(r, "regionTag"));
    }
    let region_tag = region_tag.to_vec();
    let recovery = {
        let mut n = nested(r, "recoveryPolicy")?;
        let value = recovery_policy(&mut n)?;
        n.finish()?;
        value
    };
    let initial_repo_policy = r.b("initialRepoPolicy")?.to_vec();
    let count = r.count(52, "bootstrapCerts")?;
    let mut bootstrap_certs: Vec<[u8; 48]> = Vec::with_capacity(count);
    for _ in 0..count {
        let cert = r.k("bootstrapCert")?;
        if bootstrap_certs.last().is_some_and(|prev| *prev >= cert) {
            return Err(invalid(r, "bootstrapCert"));
        }
        bootstrap_certs.push(cert);
    }
    let publication_origin = r.b("publicationOrigin")?.to_vec();
    let witness_policy_digest = r.k("witnessPolicyDigest")?;
    let min_auth_write_version = r.u("minAuthWriteVersion")?;
    in_range(r, min_auth_write_version, 2, 2, "minAuthWriteVersion")?;
    let legacy_cuts = legacy_cuts(r)?;
    let closed_at_ms = r.u("closedAtMs")?;
    let initial_owner = r.d("initialOwner")?;
    let proposer_key = r.k("proposerKey")?;
    let (proposer_alg, proposer_public) = {
        let mut n = nested(r, "proposerTypedPK")?;
        let alg = n.b("proposerTypedPK.alg")?;
        if alg.is_empty() {
            return Err(n.bad(WireErrorKind::InvalidValue, "proposerTypedPK.alg"));
        }
        let alg = alg.to_vec();
        let public = n.b("proposerTypedPK.public")?;
        if public.is_empty() {
            return Err(n.bad(WireErrorKind::InvalidValue, "proposerTypedPK.public"));
        }
        let public = public.to_vec();
        n.finish()?;
        (alg, public)
    };
    let roster_epoch = r.u("rosterEpoch")?;
    in_range(r, roster_epoch, 0, 0, "rosterEpoch")?;
    let roster = {
        let mut n = nested(r, "roster")?;
        let value = roster(&mut n)?;
        n.finish()?;
        value
    };
    let storage_role = r.u("storageRole")?;
    in_range(r, storage_role, 1, 2, "storageRole")?;
    Ok(Genesis {
        journal_log,
        identity_log,
        log_profile,
        native_hash,
        root_profile,
        root_algorithm,
        root_key_bytes,
        root_key_id,
        region_tag,
        recovery,
        initial_repo_policy,
        bootstrap_certs,
        publication_origin,
        witness_policy_digest,
        min_auth_write_version,
        legacy_cuts,
        closed_at_ms,
        initial_owner,
        proposer_key,
        proposer_alg,
        proposer_public,
        roster_epoch,
        roster,
        storage_role,
    })
}

fn legacy_cuts(r: &mut Reader<'_>) -> Result<Vec<LegacyCut>, WireError> {
    // Smallest cut: U + D + U + ID(sha384) + 3 K = 8+20+8+62+156.
    let count = r.count(254, "legacyCuts")?;
    let mut cuts: Vec<LegacyCut> = Vec::with_capacity(count);
    for _ in 0..count {
        let kind = r.u("cut.kind")?;
        in_range(r, kind, 1, 4, "cut.kind")?;
        let kind_offset = r.last_content();
        let log = r.d("cut.log")?;
        if cuts
            .last()
            .is_some_and(|prev| (prev.kind, prev.log) >= (kind, log))
        {
            return Err(Reader::err_at(
                WireErrorKind::InvalidValue,
                "cut.kind",
                kind_offset,
            ));
        }
        let size = r.u("cut.size")?;
        let root = r.id("cut.root")?;
        cuts.push(LegacyCut {
            kind,
            log,
            size,
            root,
            policy_digest: r.k("cut.policyDigest")?,
            checkpoint_digest: r.k("cut.checkpointDigest")?,
            cert_payload_id: r.k("cut.certPayloadID")?,
        });
    }
    Ok(cuts)
}

fn recovery_policy(r: &mut Reader<'_>) -> Result<RecoveryPolicy, WireError> {
    let mode = r.u("recovery.mode")?;
    in_range(r, mode, 1, 2, "recovery.mode")?;
    let threshold = r.u("recovery.threshold")?;
    let threshold_offset = r.last_content();
    let admin_required_at_enroll = r.u("recovery.adminRequiredAtEnroll")?;
    let required_min = if mode == 2 { 1 } else { 0 };
    in_range(
        r,
        admin_required_at_enroll,
        required_min,
        1,
        "recovery.adminRequiredAtEnroll",
    )?;
    // Smallest admin: D + B(empty-but-checked typedPK) = 20 + 4.
    let count = r.count(24, "recovery.admins")?;
    let mut admins: Vec<([u8; 16], Vec<u8>)> = Vec::with_capacity(count);
    for _ in 0..count {
        let account = r.d("recovery.admin.account")?;
        if admins.last().is_some_and(|(prev, _)| *prev >= account) {
            return Err(r.bad(WireErrorKind::InvalidValue, "recovery.admin.account"));
        }
        let key = r.b("recovery.admin.typedPK")?;
        if key.is_empty() || admins.iter().any(|(_, k)| k.as_slice() == key) {
            return Err(r.bad(WireErrorKind::InvalidValue, "recovery.admin.typedPK"));
        }
        admins.push((account, key.to_vec()));
    }
    let admin_count = u64::try_from(admins.len()).unwrap_or(u64::MAX);
    let threshold_ok = match mode {
        2 => threshold >= 2 && threshold <= admin_count,
        _ if admins.is_empty() => threshold == 0,
        _ => threshold >= 1 && threshold <= admin_count,
    };
    if !threshold_ok {
        return Err(Reader::err_at(
            WireErrorKind::InvalidValue,
            "recovery.threshold",
            threshold_offset,
        ));
    }
    let personal = r.b("recovery.personalRecoveryTypedPK")?;
    if mode == 2 && !personal.is_empty() {
        return Err(r.bad(
            WireErrorKind::InvalidValue,
            "recovery.personalRecoveryTypedPK",
        ));
    }
    let personal_recovery_typed_pk = personal.to_vec();
    let notice_typed_pk = r.b("recovery.noticeTypedPK")?.to_vec();
    Ok(RecoveryPolicy {
        mode,
        threshold,
        admin_required_at_enroll,
        admins,
        personal_recovery_typed_pk,
        notice_typed_pk,
    })
}

fn roster(r: &mut Reader<'_>) -> Result<Roster, WireError> {
    let publication_log = r.d("roster.publicationLog")?;
    let origin = r.b("roster.origin")?.to_vec();
    let epoch = r.u("roster.epoch")?;
    let f = r.u("roster.f")?;
    let q = r.u("roster.q")?;
    // Smallest operator: D + N + B + B = 20 + 4 + 4 + 4.
    let count = r.count(32, "roster.operators")?;
    let mut operators: Vec<Operator> = Vec::with_capacity(count);
    for _ in 0..count {
        let id = r.d("roster.operator.id")?;
        if operators.last().is_some_and(|prev| prev.id >= id) {
            return Err(r.bad(WireErrorKind::InvalidValue, "roster.operator.id"));
        }
        let keys = r.count(4, "roster.operator.noteVerifierKeys")?;
        let mut note_verifier_keys: Vec<Vec<u8>> = Vec::with_capacity(keys);
        for _ in 0..keys {
            let key = r.b("roster.operator.noteVerifierKey")?;
            if key.is_empty()
                || note_verifier_keys
                    .last()
                    .is_some_and(|prev| prev.as_slice() >= key)
            {
                return Err(r.bad(
                    WireErrorKind::InvalidValue,
                    "roster.operator.noteVerifierKey",
                ));
            }
            note_verifier_keys.push(key.to_vec());
        }
        operators.push(Operator {
            id,
            note_verifier_keys,
            strict_typed_pk: r.b("roster.operator.strictTypedPK")?.to_vec(),
            monitor_typed_pk: r.b("roster.operator.monitorTypedPK")?.to_vec(),
        });
    }
    Ok(Roster {
        publication_log,
        origin,
        epoch,
        f,
        q,
        operators,
    })
}

fn projection(r: &mut Reader<'_>, head_change: bool) -> Result<ProjectionBody, WireError> {
    let journal_log = r.d("journalLog")?;
    let request = r.d("request")?;
    let actor = r.k("actor")?;
    let candidate = r.digest("candidate")?.to_vec();
    let repo = r.d("repo")?;
    let expected_head = r.digest("expectedHead")?;
    if !head_change && expected_head.iter().any(|b| *b != 0) {
        return Err(invalid(r, "expectedHead"));
    }
    let new_head = r.digest("newHead")?;
    if !head_change && new_head != expected_head {
        return Err(invalid(r, "newHead"));
    }
    let expected_head = expected_head.to_vec();
    let new_head = new_head.to_vec();
    Ok(ProjectionBody {
        journal_log,
        request,
        actor,
        candidate,
        repo,
        expected_head,
        new_head,
        repo_index: r.u("repoIndex")?,
        envelope_digest: r.digest("envelopeDigest")?.to_vec(),
        identity_size: r.u("identitySize")?,
        identity_root: r.digest("identityRoot")?.to_vec(),
        policy: r.digest("policy")?.to_vec(),
        decision: r.digest("decision")?.to_vec(),
        evidence_set: r.digest("evidenceSet")?.to_vec(),
        object_closure: r.digest("objectClosure")?.to_vec(),
        witness_policy: r.k("witnessPolicy")?,
        stamp: r.u("stamp")?,
    })
}

fn policy(r: &mut Reader<'_>) -> Result<PolicyBody, WireError> {
    let scope = r.u("scope")?;
    match scope {
        1 => Ok(PolicyBody::Repo(Box::new(projection(r, false)?))),
        0 => Ok(PolicyBody::Domain {
            journal: r.d("J")?,
            policy_payload: r.b("policyPayload")?.to_vec(),
            auth_digest: r.k("authDigest")?,
        }),
        _ => Err(invalid(r, "scope")),
    }
}

fn log_key_lifecycle(r: &mut Reader<'_>) -> Result<LogKeyLifecycle, WireError> {
    let journal = r.d("J")?;
    let op = r.u("op")?;
    in_range(r, op, 1, 4, "op")?;
    let log = r.d("log")?;
    let cohort = op >= 3;
    if cohort != (log == [0u8; 16]) {
        return Err(invalid(r, "log"));
    }
    let kind = r.u("kind")?;
    in_range(r, kind, 1, 4, "kind")?;
    let cert = r.k("cert")?;
    let epoch = r.u("epoch")?;
    let prev = r.b("prevCert")?;
    let prev_ok = if epoch == 0 {
        prev.is_empty()
    } else {
        prev.len() == 48
    };
    if !prev_ok {
        return Err(invalid(r, "prevCert"));
    }
    let prev_cert = prev.to_vec();
    Ok(LogKeyLifecycle {
        journal,
        op,
        log,
        kind,
        cert,
        epoch,
        prev_cert,
        auth_digest: r.k("authDigest")?,
    })
}

fn root_package(r: &mut Reader<'_>, field: &'static str) -> Result<RootPackage, WireError> {
    let mut n = nested(r, field)?;
    let alg = n.b("rootPackage.alg")?;
    if alg.is_empty() {
        return Err(n.bad(WireErrorKind::InvalidValue, "rootPackage.alg"));
    }
    let alg = alg.to_vec();
    let index = n.b("rootPackage.index")?.to_vec();
    let sig = n.b("rootPackage.sig")?;
    if sig.is_empty() {
        return Err(n.bad(WireErrorKind::InvalidValue, "rootPackage.sig"));
    }
    let sig = sig.to_vec();
    n.finish()?;
    Ok(RootPackage { alg, index, sig })
}

fn root_activated(r: &mut Reader<'_>, domain: [u8; 16]) -> Result<RootActivated, WireError> {
    let journal = r.d("J")?;
    let mut n = nested(r, "R")?;
    if n.d("R.domain")? != domain {
        return Err(n.bad(WireErrorKind::ScopeMismatch, "R.domain"));
    }
    let old_root = n.k("R.oldRoot")?;
    let new_alg = n.b("R.newAlg")?.to_vec();
    let new_key = n.b("R.newKey")?.to_vec();
    let new_root = n.k("R.newRoot")?;
    if new_root == old_root {
        return Err(n.bad(WireErrorKind::InvalidValue, "R.newRoot"));
    }
    let next_epoch = n.u("R.nextEpoch")?;
    let last_witnessed_j = n.id("R.lastWitnessedJ")?;
    let region = n.b("R.region")?;
    if !region_ok(region) {
        return Err(n.bad(WireErrorKind::InvalidValue, "R.region"));
    }
    let region = region.to_vec();
    n.finish()?;
    Ok(RootActivated {
        journal,
        old_root,
        new_alg,
        new_key,
        new_root,
        next_epoch,
        last_witnessed_j,
        region,
        old_root_package: root_package(r, "oldRootPackage")?,
        new_root_package: root_package(r, "newRootPackage")?,
        auth_digest: r.k("authDigest")?,
    })
}

fn stop_disposition(r: &mut Reader<'_>) -> Result<StopDisposition, WireError> {
    let journal = r.d("J")?;
    let account = r.d("account")?;
    let lineage = r.d("lineage")?;
    let stop_payload = r.id("stopPayload")?;
    let issue_j_head = r.id("issueJHead")?;
    let issue_cut = r.u("issueCut")?;
    let expected = r.u("expected")?;
    let outcome = r.u("outcome")?;
    in_range(r, outcome, 1, 3, "outcome")?;
    Ok(StopDisposition {
        journal,
        account,
        lineage,
        stop_payload,
        issue_j_head,
        issue_cut,
        expected,
        outcome,
        cause_seq: r.u("causeSeq")?,
        cause_header: r.id("causeHeader")?,
        policy: r.id("policy")?,
    })
}

#[cfg(test)]
mod tests;
