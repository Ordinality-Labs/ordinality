//! Tier 2 merge replay (task 2.9).
//!
//! A successful `merge-record/v1` is evidence only until the verifier
//! independently recomputes the merge. Replay proceeds in one fixed order:
//! canonical record/engine checks, signed-policy digest recomputation,
//! authenticated actual-main and source tree resolution, independent DAG-base
//! enumeration, base-tree resolution, deterministic merge execution, exact
//! resolution evidence binding/application, and result-tree object-ID
//! recomputation. A divergent base set is rejected even when it would produce
//! the same result tree.
//!
//! No external merge driver is invoked. The module is sans-I/O: callers supply
//! synchronous closures over authenticated DAG, tree and object preimages. A
//! lookup miss is proof incompleteness, never an empty tree or empty base.
//! Resolution evidence must already have passed signature verification and
//! task-2.8 exact pre-state authorization; this module re-binds the evidence to
//! the record but does not derive authority from it.

use std::collections::BTreeMap;
use std::error::Error;
use std::fmt;

use crate::conflict_resolution::AuthorizedResolution;
use crate::dag_bases::{
    maximal_common_bases, DagBaseError, DagBaseErrorKind, DagLimits, DagLookup,
};
use crate::error::{DomainError, RefusalReason};
use crate::merge::{
    merge_base_set, BaseSnapshot, MergeError, MergeErrorKind, MergeInput, MergeLimits,
    MergeOutcome, MergedEntry, MergedTree, TreeEntry, TreeObjectMode, TreeSnapshot,
    MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
use crate::merge_conflict::MergeConflictHash;
use crate::merge_record::{HashAlgorithm, MergeRecord, ObjectId as RecordObjectId};
use crate::merge_resolution::{MergeMode, MergeResolution, ObjectId as ResolutionObjectId};
use crate::policy::Policy;

/// Authenticated synchronous object access needed by Tier 2 replay.
///
/// Implementations must be deterministic for one replay invocation. Parent
/// lists must be canonical for [`crate::dag_bases`]; trees must be complete
/// exact trees of authenticated change closures; resolution closures must be
/// complete exact object closures of the digest named by the authorized
/// resolution. `None` means unavailable evidence, never an empty object.
pub trait ReplayLookup: DagLookup {
    /// Returns the exact tree at an authenticated revision/entry ID.
    fn tree(&mut self, entry_id: &[u8]) -> Option<TreeSnapshot>;

    /// Returns the exact object closure selected by a resolution. Directory
    /// descendant paths are relative to the directory root; non-directories
    /// have no descendants. Providers must enforce the remaining budget before
    /// materializing the closure, returning a bound refusal when it cannot fit.
    fn resolution_object(
        &mut self,
        mode: TreeObjectMode,
        object_digest: &[u8],
        budget: ResolutionObjectBudget,
    ) -> Result<Option<ResolutionObject>, ResolutionBudgetExceeded>;
}

/// Remaining closure budget; providers must enforce this before allocation or decoding.
#[derive(Debug, Clone, Copy)]
pub struct ResolutionObjectBudget {
    /// Maximum entries including the root.
    pub max_entries: usize,
    /// Maximum payload and relative-path bytes in the complete closure.
    pub max_bytes: usize,
    /// Maximum payload bytes in any single object.
    pub max_file_bytes: usize,
}

/// The selected closure cannot be materialized within the supplied budget.
#[derive(Debug, Clone, Copy)]
pub struct ResolutionBudgetExceeded;

impl ResolutionObjectBudget {
    /// Checks an already available closure without cloning or materializing it.
    pub fn check(&self, object: &ResolutionObject) -> Result<(), ResolutionBudgetExceeded> {
        let mut entries = 1usize;
        let mut bytes = object.root.bytes.len();
        if bytes > self.max_file_bytes {
            return Err(ResolutionBudgetExceeded);
        }
        for (path, entry) in &object.descendants {
            entries = entries.checked_add(1).ok_or(ResolutionBudgetExceeded)?;
            bytes = bytes
                .checked_add(path.len())
                .and_then(|n| n.checked_add(entry.bytes.len()))
                .ok_or(ResolutionBudgetExceeded)?;
            if entry.bytes.len() > self.max_file_bytes
                || entries > self.max_entries
                || bytes > self.max_bytes
            {
                return Err(ResolutionBudgetExceeded);
            }
        }
        if entries > self.max_entries || bytes > self.max_bytes {
            return Err(ResolutionBudgetExceeded);
        }
        Ok(())
    }
}

/// Exact object closure selected by an authorized resolution.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolutionObject {
    /// Root object at the conflicted path. Its mode and digest are rechecked.
    pub root: TreeEntry,
    /// Complete descendants of a directory root, as relative paths. Empty for
    /// non-directory objects.
    pub descendants: Vec<(Vec<u8>, TreeEntry)>,
}

/// Canonical result-tree object hashing boundary.
///
/// A production implementation must canonicalize/store the exact logical tree
/// through the repository's pinned object layer (`tree/v1` in this edition)
/// and return the raw object digest. `None` is proof incompleteness.
pub trait ResultTreeHash {
    /// Returns the raw object digest for `tree` under `algorithm`.
    fn result_tree_digest(&self, algorithm: HashAlgorithm, tree: &MergedTree) -> Option<Vec<u8>>;
}

/// One exact resolution evidence pair: the signed object and the task-2.8
/// authorization output for that same object.
#[derive(Debug, Clone, Copy)]
pub struct ResolutionEvidence<'a> {
    /// Exact decoded signed resolution object.
    pub resolution: &'a MergeResolution,
    /// Exact authorization output for the same object.
    pub authorized: &'a AuthorizedResolution,
}

/// Inputs to one independent Tier 2 replay.
#[derive(Debug, Clone)]
pub struct Tier2ReplayInput<'a> {
    /// Canonical merge record being verified. Wire input must first be parsed
    /// with [`MergeRecord::decode_canonical`], not the pin-checking decoder.
    pub record: &'a MergeRecord,
    /// Exact decoded body of the signed policy named by the record.
    pub policy: &'a Policy,
    /// Exact resolution evidence for every resolution ID in the record.
    pub resolutions: &'a [ResolutionEvidence<'a>],
    /// Deterministic merge work limits.
    pub merge_limits: MergeLimits,
    /// Deterministic DAG enumeration limits.
    pub dag_limits: DagLimits,
    /// Trusted land and log pins, supplied independently of the record.
    pub trusted: TrustedReplayContext,
}

/// Land pre-state and native hash pins established by the verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustedReplayContext {
    /// Repository identifier pinned by the land verifier.
    pub repo: [u8; 16],
    /// Actual prior main head established by the land pre-state.
    pub actual_head: Vec<u8>,
    /// Source head established by the land request.
    pub source: Vec<u8>,
    /// Effective policy object identifier established by the land verifier.
    pub policy_id: Vec<u8>,
    /// Native hash algorithm pinned by the target log.
    pub hash_algorithm: HashAlgorithm,
    /// Repository, domain, journal, target log and epoch for conflict fingerprints.
    pub conflict_context: crate::rec_codec::Ctx,
}

/// Successful independently recomputed merge evidence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Tier2ReplaySuccess {
    /// Independently recomputed sorted unique maximal base Entry_IDs.
    pub recomputed_bases: Vec<Vec<u8>>,
    /// Independently produced result tree.
    pub result_tree: MergedTree,
    /// Recomputed typed result-tree object ID.
    pub result_tree_id: RecordObjectId,
    /// Number of authorized resolutions applied.
    pub applied_resolutions: usize,
}

/// Exact replay stage at which the first failure occurred. Ordinals are
/// zero-based positions in the canonical base or resolution list.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplayPosition {
    /// The merge record's canonical scalar/identity fields.
    Record,
    /// The signed policy binding.
    Policy,
    /// The actual main Entry_ID or authenticated tree.
    ActualHead,
    /// The source Entry_ID or authenticated tree.
    Source,
    /// The independently enumerated base set as a whole.
    BaseSet,
    /// One canonical base-list position.
    Base(usize),
    /// The deterministic merge computation.
    Merge,
    /// An exact conflicted path with no usable resolution; the path is in the error.
    ConflictPath,
    /// One canonical resolution-list position.
    Resolution(usize),
    /// Malformed evidence could not yet be assigned its canonical ordinal.
    ResolutionEvidence,
    /// The independently produced result-tree object ID.
    ResultTree,
}

/// Stable machine-readable Tier 2 replay failure kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ReplayErrorKind {
    /// The record value is non-canonical or an identifier has the wrong width.
    MalformedRecord,
    /// The record names another engine or engine version.
    EngineMismatch,
    /// The exact policy body does not match the record binding.
    PolicyMismatch,
    /// Authenticated DAG, tree or object evidence is missing.
    Incomplete,
    /// The record base list differs from independent DAG recomputation.
    BaseMismatch,
    /// Independent DAG-base enumeration failed closed.
    DagBaseRefusal,
    /// The deterministic merge engine refused its input or exhausted a bound.
    MergeRefusal,
    /// Resolution evidence does not reproduce the sorted IDs in the record.
    ResolutionEvidenceMismatch,
    /// A resolution object and authorization output do not describe one result.
    ResolutionBindingMismatch,
    /// A conflicted path has no exact authorized resolution.
    MissingResolution,
    /// Two resolutions name the same path.
    DuplicateResolution,
    /// A resolution is present without a matching conflict.
    UnusedResolution,
    /// The object closure returned for a resolution does not match its signed choice.
    ResolutionObjectMismatch,
    /// Applying resolutions did not produce a valid complete tree.
    InvalidResultTree,
    /// The independently recomputed result-tree ID differs from the record.
    ResultTreeMismatch,
    /// Resolution application exceeded deterministic replay limits.
    ReplayBudgetExceeded,
    /// The authenticated heads are disconnected and no genesis merge is defined.
    DisconnectedHistory,
    /// An implementation invariant failed.
    Internal,
}

impl ReplayErrorKind {
    /// Stable machine-readable error code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::MalformedRecord => "ERR_TIER2_MALFORMED_RECORD",
            Self::EngineMismatch => "ERR_TIER2_ENGINE_MISMATCH",
            Self::PolicyMismatch => "ERR_TIER2_POLICY_MISMATCH",
            Self::Incomplete => "ERR_TIER2_INCOMPLETE",
            Self::BaseMismatch => "ERR_TIER2_BASE_MISMATCH",
            Self::DagBaseRefusal => "ERR_TIER2_DAG_BASE_REFUSAL",
            Self::MergeRefusal => "ERR_TIER2_MERGE_REFUSAL",
            Self::ResolutionEvidenceMismatch => "ERR_TIER2_RESOLUTION_EVIDENCE_MISMATCH",
            Self::ResolutionBindingMismatch => "ERR_TIER2_RESOLUTION_BINDING_MISMATCH",
            Self::MissingResolution => "ERR_TIER2_MISSING_RESOLUTION",
            Self::DuplicateResolution => "ERR_TIER2_DUPLICATE_RESOLUTION",
            Self::UnusedResolution => "ERR_TIER2_UNUSED_RESOLUTION",
            Self::ResolutionObjectMismatch => "ERR_TIER2_RESOLUTION_OBJECT_MISMATCH",
            Self::InvalidResultTree => "ERR_TIER2_INVALID_RESULT_TREE",
            Self::ResultTreeMismatch => "ERR_TIER2_RESULT_TREE_MISMATCH",
            Self::DisconnectedHistory => "ERR_TIER2_DISCONNECTED_HISTORY",
            Self::ReplayBudgetExceeded => "ERR_TIER2_REPLAY_BUDGET",
            Self::Internal => "ERR_TIER2_INTERNAL",
        }
    }
}

/// First deterministic Tier 2 replay failure.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReplayError {
    kind: ReplayErrorKind,
    position: ReplayPosition,
    path: Option<Vec<u8>>,
    dag_kind: Option<DagBaseErrorKind>,
    merge_kind: Option<MergeErrorKind>,
}

impl ReplayError {
    fn new(kind: ReplayErrorKind, position: ReplayPosition) -> Self {
        Self {
            kind,
            position,
            path: None,
            dag_kind: None,
            merge_kind: None,
        }
    }

    fn with_path(kind: ReplayErrorKind, position: ReplayPosition, path: &[u8]) -> Self {
        Self {
            kind,
            position,
            path: Some(path.to_vec()),
            dag_kind: None,
            merge_kind: None,
        }
    }

    fn dag(position: ReplayPosition, error: &DagBaseError) -> Self {
        Self {
            kind: ReplayErrorKind::DagBaseRefusal,
            position,
            path: None,
            dag_kind: Some(error.kind()),
            merge_kind: None,
        }
    }

    fn merge(error: &MergeError) -> Self {
        Self {
            kind: ReplayErrorKind::MergeRefusal,
            position: ReplayPosition::Merge,
            path: error.path().map(<[u8]>::to_vec),
            dag_kind: None,
            merge_kind: Some(error.kind()),
        }
    }

    /// Stable machine-readable failure kind.
    pub const fn kind(&self) -> ReplayErrorKind {
        self.kind
    }
    /// Exact first failing replay position.
    pub const fn position(&self) -> ReplayPosition {
        self.position
    }
    /// Exact conflicted or merge-refusal path, when one exists.
    pub fn path(&self) -> Option<&[u8]> {
        self.path.as_deref()
    }
    /// Detailed DAG failure kind when `kind` is [`ReplayErrorKind::DagBaseRefusal`].
    pub const fn dag_kind(&self) -> Option<DagBaseErrorKind> {
        self.dag_kind
    }
    /// Detailed merge failure kind when `kind` is [`ReplayErrorKind::MergeRefusal`].
    pub const fn merge_kind(&self) -> Option<MergeErrorKind> {
        self.merge_kind
    }
}

impl fmt::Display for ReplayError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} at {:?}", self.kind.code(), self.position)
    }
}

impl Error for ReplayError {}

impl From<ReplayError> for DomainError {
    fn from(error: ReplayError) -> Self {
        let reason = match error.kind {
            ReplayErrorKind::MergeRefusal
                if matches!(
                    error.merge_kind,
                    Some(
                        MergeErrorKind::PathBudgetExceeded
                            | MergeErrorKind::ByteBudgetExceeded
                            | MergeErrorKind::DiffBudgetExceeded
                            | MergeErrorKind::WorkBudgetExceeded
                            | MergeErrorKind::ConflictBudgetExceeded
                    )
                ) =>
            {
                RefusalReason::BoundExceeded
            }
            ReplayErrorKind::DagBaseRefusal
                if matches!(
                    error.dag_kind,
                    Some(
                        DagBaseErrorKind::NodeBudgetExceeded | DagBaseErrorKind::EdgeBudgetExceeded
                    )
                ) =>
            {
                RefusalReason::BoundExceeded
            }
            ReplayErrorKind::ReplayBudgetExceeded => RefusalReason::BoundExceeded,
            ReplayErrorKind::Incomplete => RefusalReason::IncompleteEvidence,
            ReplayErrorKind::DagBaseRefusal
                if error.dag_kind == Some(DagBaseErrorKind::Incomplete) =>
            {
                RefusalReason::IncompleteEvidence
            }
            _ => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

fn fail<T>(kind: ReplayErrorKind, position: ReplayPosition) -> Result<T, ReplayError> {
    Err(ReplayError::new(kind, position))
}

fn digest_bytes<H: MergeConflictHash + ?Sized>(
    algorithm: HashAlgorithm,
    bytes: &[u8],
    hash: &H,
) -> Vec<u8> {
    match algorithm {
        HashAlgorithm::Sha384 => hash.sha384(bytes).to_vec(),
        HashAlgorithm::Sha512 => hash.sha512(bytes).to_vec(),
    }
}

fn resolution_algorithm(algorithm: HashAlgorithm) -> crate::merge_resolution::HashAlgorithm {
    match algorithm {
        HashAlgorithm::Sha384 => crate::merge_resolution::HashAlgorithm::Sha384,
        HashAlgorithm::Sha512 => crate::merge_resolution::HashAlgorithm::Sha512,
    }
}

fn record_id_equals_resolution_id(left: &RecordObjectId, right: &ResolutionObjectId) -> bool {
    left.algorithm.name() == right.algorithm.name() && left.digest == right.digest
}

fn typed_id_equals_resolution_id(
    left: &crate::rec_codec::TypedId,
    right: &ResolutionObjectId,
) -> bool {
    left.alg.name() == right.algorithm.name() && left.digest == right.digest
}

fn compare_resolution_ids(
    left: &ResolutionObjectId,
    right: &ResolutionObjectId,
) -> std::cmp::Ordering {
    (left.algorithm.name(), left.digest.as_slice())
        .cmp(&(right.algorithm.name(), right.digest.as_slice()))
}

fn first_list_mismatch<T: Eq>(expected: &[T], actual: &[T]) -> Option<usize> {
    expected
        .iter()
        .zip(actual.iter())
        .position(|(left, right)| left != right)
        .or_else(|| {
            if expected.len() == actual.len() {
                None
            } else {
                Some(expected.len().min(actual.len()))
            }
        })
}

fn check_id_widths(record: &MergeRecord, algorithm: HashAlgorithm) -> Result<(), ReplayError> {
    if record.actual_head.len() != algorithm.digest_len() {
        return fail(ReplayErrorKind::MalformedRecord, ReplayPosition::ActualHead);
    }
    if record.source.len() != algorithm.digest_len() {
        return fail(ReplayErrorKind::MalformedRecord, ReplayPosition::Source);
    }
    for (index, base) in record.bases.iter().enumerate() {
        if base.len() != algorithm.digest_len() {
            return fail(
                ReplayErrorKind::MalformedRecord,
                ReplayPosition::Base(index),
            );
        }
    }
    if record.policy_id.len() != algorithm.digest_len() {
        return fail(ReplayErrorKind::MalformedRecord, ReplayPosition::Policy);
    }
    Ok(())
}

fn check_policy<H: MergeConflictHash + ?Sized>(
    record: &MergeRecord,
    policy: &Policy,
    algorithm: HashAlgorithm,
    hash: &H,
) -> Result<(), ReplayError> {
    if policy.repo != Some(record.repo) {
        return fail(ReplayErrorKind::PolicyMismatch, ReplayPosition::Policy);
    }
    let encoded = policy
        .encode()
        .map_err(|_| ReplayError::new(ReplayErrorKind::PolicyMismatch, ReplayPosition::Policy))?;
    if digest_bytes(algorithm, &encoded, hash) != record.policy_id {
        return fail(ReplayErrorKind::PolicyMismatch, ReplayPosition::Policy);
    }
    Ok(())
}

fn check_resolution_consistency(
    index: usize,
    evidence: &ResolutionEvidence<'_>,
) -> Result<(), ReplayError> {
    let resolution = evidence.resolution;
    let authorized = evidence.authorized;
    let consistent =
        typed_id_equals_resolution_id(&authorized.conflict_fingerprint, &resolution.conflict)
            && authorized.path == resolution.path
            && authorized.mode == resolution.mode
            && authorized.object_digest == resolution.object_digest;
    if consistent {
        Ok(())
    } else {
        fail(
            ReplayErrorKind::ResolutionBindingMismatch,
            ReplayPosition::Resolution(index),
        )
    }
}

fn check_resolution_ids<'a, H: MergeConflictHash + ?Sized>(
    record: &MergeRecord,
    evidence: &[ResolutionEvidence<'a>],
    algorithm: HashAlgorithm,
    hash: &H,
) -> Result<Vec<ResolutionEvidence<'a>>, ReplayError> {
    let mut recomputed = Vec::with_capacity(evidence.len());
    for item in evidence {
        let bytes = item.resolution.encode().map_err(|_| {
            ReplayError::new(
                ReplayErrorKind::ResolutionBindingMismatch,
                ReplayPosition::ResolutionEvidence,
            )
        })?;
        let digest = digest_bytes(algorithm, &bytes, hash);
        if digest.len() != algorithm.digest_len() {
            return fail(
                ReplayErrorKind::ResolutionEvidenceMismatch,
                ReplayPosition::ResolutionEvidence,
            );
        }
        recomputed.push((
            ResolutionObjectId {
                algorithm: resolution_algorithm(algorithm),
                digest,
            },
            *item,
        ));
    }
    recomputed.sort_by(|left, right| compare_resolution_ids(&left.0, &right.0));
    let content_position = record
        .resolutions
        .iter()
        .zip(recomputed.iter())
        .position(|(expected, (actual, _))| !record_id_equals_resolution_id(expected, actual));
    let position = content_position.or_else(|| {
        if record.resolutions.len() == recomputed.len() {
            None
        } else {
            Some(record.resolutions.len().min(recomputed.len()))
        }
    });
    if let Some(position) = position {
        return fail(
            ReplayErrorKind::ResolutionEvidenceMismatch,
            ReplayPosition::Resolution(position),
        );
    }
    let ordered: Vec<_> = recomputed.into_iter().map(|(_, item)| item).collect();
    for (index, item) in ordered.iter().enumerate() {
        check_resolution_consistency(index, item)?;
    }
    Ok(ordered)
}

fn mode_to_tree_mode(mode: MergeMode) -> Option<TreeObjectMode> {
    match mode {
        MergeMode::AbsentEmpty => None,
        MergeMode::Blob => Some(TreeObjectMode::Blob),
        MergeMode::Executable => Some(TreeObjectMode::Executable),
        MergeMode::Symlink => Some(TreeObjectMode::Symlink),
        MergeMode::Gitlink => Some(TreeObjectMode::GitLink),
        MergeMode::Directory => Some(TreeObjectMode::Directory),
    }
}

fn remove_subtree(entries: &mut BTreeMap<Vec<u8>, MergedEntry>, path: &[u8]) {
    let mut prefix = path.to_vec();
    prefix.push(b'/');
    entries.retain(|candidate, _| candidate != path && !candidate.starts_with(&prefix));
}

fn joined_path(root: &[u8], relative: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(root.len().saturating_add(relative.len()).saturating_add(1));
    out.extend_from_slice(root);
    out.push(b'/');
    out.extend_from_slice(relative);
    out
}

fn apply_one_resolution(
    entries: &mut BTreeMap<Vec<u8>, MergedEntry>,
    index: usize,
    evidence: &ResolutionEvidence<'_>,
    resolved_object: Option<ResolutionObject>,
) -> Result<(), ReplayError> {
    let path = evidence.resolution.path.clone();
    let Some(mode) = mode_to_tree_mode(evidence.resolution.mode) else {
        remove_subtree(entries, &path);
        return Ok(());
    };
    let object = resolved_object.ok_or_else(|| {
        ReplayError::new(
            ReplayErrorKind::Incomplete,
            ReplayPosition::Resolution(index),
        )
    })?;
    if object.root.mode != mode
        || object.root.object_digest != evidence.resolution.object_digest
        || (mode != TreeObjectMode::Directory && !object.descendants.is_empty())
    {
        return fail(
            ReplayErrorKind::ResolutionObjectMismatch,
            ReplayPosition::Resolution(index),
        );
    }
    remove_subtree(entries, &path);
    entries.insert(
        path.clone(),
        MergedEntry {
            mode: object.root.mode,
            bytes: object.root.bytes,
        },
    );
    for (relative, entry) in object.descendants {
        let full = joined_path(&path, &relative);
        if entries
            .insert(
                full,
                MergedEntry {
                    mode: entry.mode,
                    bytes: entry.bytes,
                },
            )
            .is_some()
        {
            return fail(
                ReplayErrorKind::ResolutionObjectMismatch,
                ReplayPosition::Resolution(index),
            );
        }
    }
    Ok(())
}

type SelectedClosure = (Vec<u8>, BTreeMap<Vec<u8>, TreeEntry>);

fn replay_budget_error(index: usize) -> ReplayError {
    ReplayError::new(
        ReplayErrorKind::ReplayBudgetExceeded,
        ReplayPosition::Resolution(index),
    )
}

fn charge_replay_work(
    work: &mut u64,
    amount: usize,
    limit: u64,
    index: usize,
) -> Result<(), ReplayError> {
    *work = work
        .checked_add(u64::try_from(amount).map_err(|_| replay_budget_error(index))?)
        .ok_or_else(|| replay_budget_error(index))?;
    if *work > limit {
        return Err(replay_budget_error(index));
    }
    Ok(())
}

fn apply_resolutions<L: ReplayLookup, H: MergeConflictHash + ?Sized>(
    clean_entries: &BTreeMap<Vec<u8>, MergedEntry>,
    conflicts: &[crate::merge::PathMergeConflict],
    evidence: &[ResolutionEvidence<'_>],
    lookup: &mut L,
    input: &Tier2ReplayInput<'_>,
    native_hash: &H,
) -> Result<MergedTree, ReplayError> {
    let trusted = &input.trusted;
    let bases = &input.record.bases;
    let main = &trusted.actual_head;
    let source = &trusted.source;
    let policy_id = &trusted.policy_id;
    let algorithm = trusted.hash_algorithm;
    let limits = input.merge_limits;
    let mut by_path: BTreeMap<Vec<u8>, (usize, ResolutionEvidence<'_>)> = BTreeMap::new();
    for (index, item) in evidence.iter().copied().enumerate() {
        if by_path
            .insert(item.resolution.path.clone(), (index, item))
            .is_some()
        {
            return fail(
                ReplayErrorKind::DuplicateResolution,
                ReplayPosition::Resolution(index),
            );
        }
    }
    let mut entries = clean_entries.clone();
    let mut resolution_entries = 0usize;
    let mut resolution_bytes = 0usize;
    let mut application_work = 0u64;
    let mut selected_closures: Vec<SelectedClosure> = Vec::new();
    for conflict in conflicts {
        let Some((index, item)) = by_path.remove(&conflict.path) else {
            return Err(ReplayError::with_path(
                ReplayErrorKind::MissingResolution,
                ReplayPosition::ConflictPath,
                &conflict.path,
            ));
        };
        let hash_alg = match algorithm {
            HashAlgorithm::Sha384 => crate::rec_codec::HashAlg::Sha384,
            HashAlgorithm::Sha512 => crate::rec_codec::HashAlg::Sha512,
        };
        let conflict_record = crate::merge_conflict::MergeConflict {
            ctx: trusted.conflict_context.clone(),
            main: crate::rec_codec::TypedId {
                alg: hash_alg,
                digest: main.to_vec(),
            },
            source: crate::rec_codec::TypedId {
                alg: hash_alg,
                digest: source.to_vec(),
            },
            bases: bases
                .iter()
                .map(|id| crate::rec_codec::TypedId {
                    alg: hash_alg,
                    digest: id.clone(),
                })
                .collect(),
            path: conflict.path.clone(),
            terms: conflict.terms.clone(),
            policy: crate::rec_codec::TypedId {
                alg: hash_alg,
                digest: policy_id.to_vec(),
            },
        };
        let fingerprint = conflict_record
            .fingerprint(hash_alg, native_hash)
            .map_err(|_| {
                ReplayError::new(ReplayErrorKind::Internal, ReplayPosition::Resolution(index))
            })?;
        if !typed_id_equals_resolution_id(&fingerprint, &item.resolution.conflict)
            || fingerprint != item.authorized.conflict_fingerprint
            || item.resolution.ctx.domain != trusted.conflict_context.domain
            || item.resolution.ctx.journal != trusted.conflict_context.journal
            || Some(item.resolution.ctx.repo) != trusted.conflict_context.repo
            || item.resolution.ctx.target_log != trusted.conflict_context.target_log
            || item.resolution.ctx.policy_epoch != trusted.conflict_context.policy_epoch
        {
            return fail(
                ReplayErrorKind::ResolutionBindingMismatch,
                ReplayPosition::Resolution(index),
            );
        }
        let mut resolved_object = None;
        let mut selected = BTreeMap::new();
        if let Some(mode) = mode_to_tree_mode(item.resolution.mode) {
            let budget = ResolutionObjectBudget {
                max_entries: limits
                    .max_paths_per_snapshot
                    .saturating_sub(resolution_entries)
                    .min(
                        usize::try_from(limits.max_work_units.saturating_sub(application_work))
                            .unwrap_or(usize::MAX),
                    ),
                max_bytes: limits
                    .max_total_input_bytes
                    .saturating_sub(resolution_bytes)
                    .min(
                        usize::try_from(limits.max_work_units.saturating_sub(application_work))
                            .unwrap_or(usize::MAX),
                    ),
                max_file_bytes: limits.max_file_bytes,
            };
            let object = lookup
                .resolution_object(mode, &item.resolution.object_digest, budget)
                .map_err(|_| {
                    ReplayError::new(
                        ReplayErrorKind::ReplayBudgetExceeded,
                        ReplayPosition::Resolution(index),
                    )
                })?
                .ok_or_else(|| {
                    ReplayError::new(
                        ReplayErrorKind::Incomplete,
                        ReplayPosition::Resolution(index),
                    )
                })?;
            budget.check(&object).map_err(|_| {
                ReplayError::new(
                    ReplayErrorKind::ReplayBudgetExceeded,
                    ReplayPosition::Resolution(index),
                )
            })?;
            let count = 1usize.checked_add(object.descendants.len());
            let bytes = object.root.bytes.len().checked_add(
                object
                    .descendants
                    .iter()
                    .map(|(path, entry)| path.len().saturating_add(entry.bytes.len()))
                    .fold(0usize, usize::saturating_add),
            );
            resolution_entries = resolution_entries.saturating_add(count.unwrap_or(usize::MAX));
            resolution_bytes = resolution_bytes.saturating_add(bytes.unwrap_or(usize::MAX));
            charge_replay_work(
                &mut application_work,
                count.unwrap_or(usize::MAX),
                limits.max_work_units,
                index,
            )?;
            charge_replay_work(
                &mut application_work,
                bytes.unwrap_or(usize::MAX),
                limits.max_work_units,
                index,
            )?;
            if resolution_entries > limits.max_paths_per_snapshot
                || resolution_bytes > limits.max_total_input_bytes
                || object.root.bytes.len() > limits.max_file_bytes
                || object
                    .descendants
                    .iter()
                    .any(|(_, entry)| entry.bytes.len() > limits.max_file_bytes)
                || application_work > limits.max_work_units
            {
                return fail(
                    ReplayErrorKind::ReplayBudgetExceeded,
                    ReplayPosition::Resolution(index),
                );
            }
            selected.insert(conflict.path.clone(), object.root.clone());
            if mode == TreeObjectMode::Directory {
                for (relative, entry) in &object.descendants {
                    selected.insert(joined_path(&conflict.path, relative), entry.clone());
                }
            }
            resolved_object = Some(object);
        }
        for (parent, expected) in &selected_closures {
            charge_replay_work(&mut application_work, 1, limits.max_work_units, index)?;
            let mut prefix = parent.clone();
            prefix.push(b'/');
            if conflict.path != *parent && conflict.path.starts_with(&prefix) {
                let mut child_prefix = conflict.path.clone();
                child_prefix.push(b'/');
                charge_replay_work(
                    &mut application_work,
                    expected.len().saturating_add(selected.len()),
                    limits.max_work_units,
                    index,
                )?;
                let expected_child = expected
                    .iter()
                    .filter(|(path, _)| *path == &conflict.path || path.starts_with(&child_prefix));
                if !expected_child.eq(selected.iter()) {
                    return fail(
                        ReplayErrorKind::ResolutionBindingMismatch,
                        ReplayPosition::Resolution(index),
                    );
                }
            }
        }
        // retain() scans the current map; charge the scan and every insertion
        // before either operation, including deletion-only resolutions.
        let scan_work = entries.iter().fold(0usize, |total, (path, _)| {
            total.saturating_add(path.len()).saturating_add(1)
        });
        charge_replay_work(
            &mut application_work,
            scan_work.saturating_add(selected.len()),
            limits.max_work_units,
            index,
        )?;
        selected_closures.push((conflict.path.clone(), selected));
        apply_one_resolution(&mut entries, index, &item, resolved_object)?;
    }
    if let Some((_, (index, _))) = by_path.into_iter().next() {
        return fail(
            ReplayErrorKind::UnusedResolution,
            ReplayPosition::Resolution(index),
        );
    }
    MergedTree::new(entries).map_err(|merge_error| {
        let mut error = ReplayError::new(
            ReplayErrorKind::InvalidResultTree,
            ReplayPosition::ResultTree,
        );
        error.path = merge_error.path().map(<[u8]>::to_vec);
        error.merge_kind = Some(merge_error.kind());
        error
    })
}

/// Independently replays one successful merge record.
///
/// The canonical base-list comparison occurs before tree merging and is never
/// skipped because a supplied result tree happens to match. The returned error
/// is the first failure in the fixed replay order documented at the module root.
pub fn replay_merge<L, H, R>(
    lookup: &mut L,
    input: Tier2ReplayInput<'_>,
    native_hash: &H,
    result_tree_hash: &R,
) -> Result<Tier2ReplaySuccess, ReplayError>
where
    L: ReplayLookup,
    H: MergeConflictHash + ?Sized,
    R: ResultTreeHash + ?Sized,
{
    let record = input.record;
    record
        .encode()
        .map_err(|_| ReplayError::new(ReplayErrorKind::MalformedRecord, ReplayPosition::Record))?;
    if record.engine_id != MERGE_ENGINE_ID || record.engine_version != MERGE_ENGINE_VERSION {
        return fail(ReplayErrorKind::EngineMismatch, ReplayPosition::Record);
    }
    let algorithm = input.trusted.hash_algorithm;
    if record.result_tree.algorithm != algorithm {
        return fail(ReplayErrorKind::EngineMismatch, ReplayPosition::Record);
    }
    if record.repo != input.trusted.repo
        || record.actual_head != input.trusted.actual_head
        || record.source != input.trusted.source
        || record.policy_id != input.trusted.policy_id
        || input.trusted.conflict_context.repo != Some(input.trusted.repo)
        || input.trusted.conflict_context.policy_epoch != input.policy.epoch
        || input.trusted.conflict_context.domain != input.policy.domain
    {
        return fail(ReplayErrorKind::MalformedRecord, ReplayPosition::Record);
    }
    check_id_widths(record, algorithm)?;
    check_policy(record, input.policy, algorithm, native_hash)?;

    let main_tree = lookup
        .tree(&record.actual_head)
        .ok_or_else(|| ReplayError::new(ReplayErrorKind::Incomplete, ReplayPosition::ActualHead))?;
    let source_tree = lookup
        .tree(&record.source)
        .ok_or_else(|| ReplayError::new(ReplayErrorKind::Incomplete, ReplayPosition::Source))?;
    let recomputed_bases = maximal_common_bases(
        lookup,
        &input.trusted.actual_head,
        &input.trusted.source,
        input.dag_limits,
    )
    .map_err(|error| ReplayError::dag(ReplayPosition::BaseSet, &error))?;
    if let Some(position) = first_list_mismatch(&recomputed_bases, &record.bases) {
        return fail(
            ReplayErrorKind::BaseMismatch,
            ReplayPosition::Base(position),
        );
    }
    if recomputed_bases.is_empty() {
        return fail(
            ReplayErrorKind::DisconnectedHistory,
            ReplayPosition::BaseSet,
        );
    }
    if recomputed_bases.len() > input.merge_limits.max_bases {
        let mut error = ReplayError::new(ReplayErrorKind::MergeRefusal, ReplayPosition::BaseSet);
        error.merge_kind = Some(MergeErrorKind::PathBudgetExceeded);
        return Err(error);
    }

    let mut base_snapshots = Vec::with_capacity(recomputed_bases.len());
    for (index, entry_id) in recomputed_bases.iter().enumerate() {
        let tree = lookup.tree(entry_id).ok_or_else(|| {
            ReplayError::new(ReplayErrorKind::Incomplete, ReplayPosition::Base(index))
        })?;
        base_snapshots.push(BaseSnapshot {
            entry_id: entry_id.clone(),
            tree,
        });
    }

    let outcome = merge_base_set(MergeInput {
        bases: &base_snapshots,
        main: &main_tree,
        source: &source_tree,
        policy: input.policy,
        engine_version: record.engine_version,
        limits: input.merge_limits,
    })
    .map_err(|error| ReplayError::merge(&error))?;
    let resolutions = check_resolution_ids(record, input.resolutions, algorithm, native_hash)?;

    let (result_tree, applied_resolutions) = match outcome {
        MergeOutcome::Merged(tree) => {
            if let Some((index, _)) = resolutions.iter().enumerate().next() {
                return fail(
                    ReplayErrorKind::UnusedResolution,
                    ReplayPosition::Resolution(index),
                );
            }
            (tree, 0)
        }
        MergeOutcome::Conflict(conflicts) => {
            if conflicts.is_empty() {
                return fail(ReplayErrorKind::Internal, ReplayPosition::Merge);
            }
            let tree = apply_resolutions(
                conflicts.clean_entries(),
                conflicts.conflicts(),
                &resolutions,
                lookup,
                &input,
                native_hash,
            )?;
            (tree, input.resolutions.len())
        }
    };

    let result_bytes = result_tree
        .entries()
        .iter()
        .try_fold(0usize, |total, (path, entry)| {
            total
                .checked_add(path.len())
                .and_then(|total| total.checked_add(entry.bytes.len()))
        });
    if result_tree.len() > input.merge_limits.max_paths_per_snapshot
        || result_bytes.is_none_or(|bytes| bytes > input.merge_limits.max_total_input_bytes)
        || result_tree
            .entries()
            .values()
            .any(|entry| entry.bytes.len() > input.merge_limits.max_file_bytes)
    {
        return fail(
            ReplayErrorKind::ReplayBudgetExceeded,
            ReplayPosition::ResultTree,
        );
    }
    let digest = result_tree_hash
        .result_tree_digest(algorithm, &result_tree)
        .ok_or_else(|| ReplayError::new(ReplayErrorKind::Incomplete, ReplayPosition::ResultTree))?;
    if digest.len() != algorithm.digest_len() || digest != record.result_tree.digest {
        return fail(
            ReplayErrorKind::ResultTreeMismatch,
            ReplayPosition::ResultTree,
        );
    }

    Ok(Tier2ReplaySuccess {
        recomputed_bases,
        result_tree,
        result_tree_id: record.result_tree.clone(),
        applied_resolutions,
    })
}

#[cfg(test)]
mod tests;
