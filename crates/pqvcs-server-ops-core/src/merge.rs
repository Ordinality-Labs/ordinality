//! Deterministic bounded exact three-way tree merge.
//!
//! This module implements merge engine version [`MERGE_ENGINE_VERSION`]. The
//! engine is deliberately small, pure and fail-closed: path bytes, line-ending
//! bytes and Unicode bytes are never normalized; gitlinks and symlinks are
//! opaque; binary objects are never line-merged; and text is merged only when
//! the signed policy selects `TextUtf8` for the exact path. A divergent base
//! set is never replaced by an invented virtual base. If two maximal bases
//! disagree at a path and the two heads also disagree there, the path is a
//! structured conflict carrying every base term.
//!
//! [`Policy`] values supplied here must be the exact decoded bodies of signed
//! `policy/v1` objects accepted by the caller. The merge implementation reads
//! only their closed k=2 merge rows. It does not infer modes from object bytes,
//! file names, filesystem mode bits, Git attributes or any unsigned input.
//!
//! The output is either a complete exact merged snapshot or a complete bounded
//! set of per-path conflicts. Conflict records are evidence only: this module
//! has no journal or main-reference effect, and callers must not append them
//! to main. Encoding them as `merge-conflict/v1`, binding repository context
//! and enforcing resolution authority are the responsibility of the conflict
//! and resolution codecs in later tasks.

use std::collections::{BTreeMap, BTreeSet};
use std::error::Error;
use std::fmt;

use crate::dag_bases::compare_entry_ids;
use crate::merge_conflict::{ConflictMode, ConflictSide, ConflictTerm};
use crate::merge_text::{merge_text_entries, WorkMeter};
use pqvcs_server_error::error::{DomainError, RefusalReason};
use pqvcs_wire::policy::{Policy, Rule};

pub use pqvcs_wire::merge::{
    is_supported_merge_engine_version, MERGE_ENGINE_ID, MERGE_ENGINE_VERSION,
};
/// Largest raw object digest carried as merge evidence.
pub const MAX_OBJECT_DIGEST_BYTES: usize = 64;

const MERGE_MODE_TEXT_UTF8: u64 = 1;
const MERGE_MODE_BINARY_OPAQUE: u64 = 2;
const MERGE_MODE_CONFLICT_ALWAYS: u64 = 3;

/// Bounded deterministic work limits for one merge invocation.
///
/// All dimensions are work units or counts, never wall-clock observations.
/// The default is conservative interface sizing rather than a deployment
/// sizing decision; production callers select explicit operation limits.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MergeLimits {
    /// Maximum number of maximal-base snapshots supplied to one merge.
    pub max_bases: usize,
    /// Maximum entries in any one input snapshot.
    pub max_paths_per_snapshot: usize,
    /// Maximum bytes in one blob, symlink target or gitlink payload.
    pub max_file_bytes: usize,
    /// Maximum total logical payload bytes across all input snapshots.
    pub max_total_input_bytes: usize,
    /// Maximum lines in one text object participating in a line merge.
    pub max_lines_per_file: usize,
    /// Maximum dynamic-programming cells for one pairwise line LCS.
    pub max_diff_cells: usize,
    /// Maximum conflicted paths returned by one merge.
    pub max_conflicts: usize,
    /// Maximum total deterministic merge work units.
    pub max_work_units: u64,
}

impl MergeLimits {
    /// Conservative interface defaults for the exact merge engine.
    pub const fn interface_default() -> Self {
        Self {
            max_bases: 64,
            max_paths_per_snapshot: 65_536,
            max_file_bytes: 16_777_216,
            max_total_input_bytes: 67_108_864,
            max_lines_per_file: 262_144,
            max_diff_cells: 4_194_304,
            max_conflicts: 4_096,
            max_work_units: 268_435_456,
        }
    }

    fn validate(self) -> Result<(), MergeError> {
        if self.max_bases == 0
            || self.max_paths_per_snapshot == 0
            || self.max_file_bytes == 0
            || self.max_total_input_bytes == 0
            || self.max_lines_per_file == 0
            || self.max_diff_cells == 0
            || self.max_conflicts == 0
            || self.max_work_units == 0
        {
            Err(MergeError::new(MergeErrorKind::InvalidLimits))
        } else {
            Ok(())
        }
    }
}

/// A signed tree-entry mode participating in merge decisions.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum TreeObjectMode {
    /// A regular non-executable blob.
    Blob,
    /// An executable blob.
    Executable,
    /// A symbolic link whose target bytes are opaque.
    Symlink,
    /// A submodule/gitlink whose payload is always opaque.
    GitLink,
    /// A directory.
    Directory,
}

impl TreeObjectMode {
    fn conflict_mode(self) -> ConflictMode {
        match self {
            Self::Blob => ConflictMode::Blob,
            Self::Executable => ConflictMode::Executable,
            Self::Symlink => ConflictMode::Symlink,
            Self::GitLink => ConflictMode::GitLink,
            Self::Directory => ConflictMode::Directory,
        }
    }
}

/// One exact input tree entry.
///
/// `object_digest` is the raw digest part of the signed object identifier and
/// is carried into conflict evidence. Merge equality is exact logical mode and
/// payload bytes, never a digest-only shortcut. Directory presence is
/// structural, so a changed descendant does not by itself make the directory
/// entry a direct edit; the recursive directory digest is still used as
/// fail-closed evidence when deciding whether deleting a directory races with
/// a subtree modification. `bytes` is the exact logical object
/// payload for blobs and executable files, the exact symlink target bytes for
/// symlinks, and the exact opaque gitlink payload for gitlinks. Directories
/// carry no payload bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeEntry {
    /// Signed tree-entry mode.
    pub mode: TreeObjectMode,
    /// Raw object digest evidence, nonempty and at most 64 bytes.
    pub object_digest: Vec<u8>,
    /// Exact logical payload bytes; empty for directories.
    pub bytes: Vec<u8>,
}

impl TreeEntry {
    /// Constructs one entry after validating evidence shape.
    pub fn new(
        mode: TreeObjectMode,
        object_digest: Vec<u8>,
        bytes: Vec<u8>,
    ) -> Result<Self, MergeError> {
        let entry = Self {
            mode,
            object_digest,
            bytes,
        };
        validate_entry(&entry, None)?;
        Ok(entry)
    }
}

/// A complete flat exact tree snapshot.
///
/// Paths are raw `/`-separated byte strings. They are compared only as bytes.
/// Empty segments, `.` and `..` segments, embedded NUL bytes, empty paths and
/// oversized paths are refused rather than normalized. Non-UTF-8 and visually
/// similar Unicode path bytes otherwise remain distinct exact bytes.
///
/// Every proper parent of a nested path must be present explicitly as a
/// directory. This mirrors hierarchical tree structure while keeping merge
/// traversal deterministic and flat.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TreeSnapshot {
    entries: BTreeMap<Vec<u8>, TreeEntry>,
}

impl TreeSnapshot {
    /// Constructs an empty snapshot.
    pub fn empty() -> Self {
        Self {
            entries: BTreeMap::new(),
        }
    }

    /// Constructs a validated snapshot from exact entries.
    ///
    /// Duplicate exact paths and inconsistent parent/file structure are
    /// refused. No duplicate collapse, path case folding, Unicode
    /// normalization or separator rewriting is performed.
    pub fn new(entries: Vec<(Vec<u8>, TreeEntry)>) -> Result<Self, MergeError> {
        let mut map = BTreeMap::new();
        for (path, entry) in entries {
            validate_path(&path)?;
            validate_entry(&entry, Some(&path))?;
            if map.insert(path.clone(), entry).is_some() {
                return Err(MergeError::with_path(
                    MergeErrorKind::InvalidTreeShape,
                    &path,
                ));
            }
        }
        validate_hierarchy(&map, |entry| entry.mode)?;
        Ok(Self { entries: map })
    }

    /// Returns entries in deterministic raw-byte lexicographic path order.
    pub const fn entries(&self) -> &BTreeMap<Vec<u8>, TreeEntry> {
        &self.entries
    }

    /// Returns the exact entry at `path`, if present.
    pub fn get(&self, path: &[u8]) -> Option<&TreeEntry> {
        self.entries.get(path)
    }

    /// Number of entries in the snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the snapshot has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// One maximal base snapshot and the sorted base entry identity it represents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseSnapshot {
    /// Raw maximal-base entry identifier bytes from the DAG-base calculation.
    pub entry_id: Vec<u8>,
    /// Exact tree snapshot at that maximal base.
    pub tree: TreeSnapshot,
}

/// Complete input to one deterministic merge.
#[derive(Debug, Clone, Copy)]
pub struct MergeInput<'a> {
    /// Sorted unique maximal bases ordered by the canonical entry-ID order.
    /// An empty base set represents an absent base for every path.
    pub bases: &'a [BaseSnapshot],
    /// Exact tree at actual main before the merge.
    pub main: &'a TreeSnapshot,
    /// Exact source tree being merged.
    pub source: &'a TreeSnapshot,
    /// Exact decoded body of the signed policy under which the merge is run.
    pub policy: &'a Policy,
    /// Requested merge engine version. Supported versions are 1 and 2.
    pub engine_version: u32,
    /// Deterministic work-unit limits.
    pub limits: MergeLimits,
}

/// The policy-selected merge behavior for one exact path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum PolicyMergeMode {
    /// Valid UTF-8 blobs may be line-merged byte-exactly.
    TextUtf8,
    /// Object bytes are opaque and are never line-merged.
    BinaryOpaque,
    /// Any incoming source change requiring a merge decision conflicts.
    ConflictAlways,
}

impl PolicyMergeMode {
    fn from_policy_value(value: u64) -> Option<Self> {
        match value {
            MERGE_MODE_TEXT_UTF8 => Some(Self::TextUtf8),
            MERGE_MODE_BINARY_OPAQUE => Some(Self::BinaryOpaque),
            MERGE_MODE_CONFLICT_ALWAYS => Some(Self::ConflictAlways),
            _ => None,
        }
    }
}

/// One merged output entry. The digest is deliberately absent because newly
/// merged text objects have no pre-existing object identifier. Callers store
/// or canonicalize these exact bytes through the repository object layer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedEntry {
    /// Output entry mode.
    pub mode: TreeObjectMode,
    /// Exact output logical payload bytes; empty for directories.
    pub bytes: Vec<u8>,
}

/// A complete merged tree snapshot in deterministic path order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedTree {
    entries: BTreeMap<Vec<u8>, MergedEntry>,
}

impl MergedTree {
    #[doc(hidden)]
    pub fn new(entries: BTreeMap<Vec<u8>, MergedEntry>) -> Result<Self, MergeError> {
        validate_hierarchy(&entries, |entry| entry.mode)?;
        Ok(Self { entries })
    }

    /// Returns entries in deterministic raw-byte lexicographic path order.
    pub const fn entries(&self) -> &BTreeMap<Vec<u8>, MergedEntry> {
        &self.entries
    }

    /// Returns the exact output entry at `path`, if present.
    pub fn get(&self, path: &[u8]) -> Option<&MergedEntry> {
        self.entries.get(path)
    }

    /// Number of entries in the output snapshot.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the output snapshot has no entries.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// Why automatic exact merging refused one path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeConflictReason {
    /// The signed policy selects conflict-always and the source changed.
    ForcedByPolicy,
    /// Both heads changed a binary-opaque object differently.
    BinaryOpaque,
    /// Both heads changed a gitlink differently.
    GitLinkOpaque,
    /// Both heads changed a symlink target differently.
    SymlinkOpaque,
    /// Text line merging found overlapping divergent edits.
    TextConflict,
    /// TextUtf8 content was invalid UTF-8 or contained NUL, so it was not line-merged.
    TextIneligible,
    /// Both heads added the same previously absent path differently.
    AddAdd,
    /// One head deleted or replaced the path while the other modified it.
    DeleteModify,
    /// Both heads changed the entry to incompatible object modes.
    ModeConflict,
    /// The heads disagree over file-versus-directory structure.
    PathConflict,
    /// Divergent maximal bases provide no single exact base for the path.
    DivergentBases,
}

/// One structured per-path conflict in raw exact path bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PathMergeConflict {
    /// Exact raw conflicted path bytes.
    pub path: Vec<u8>,
    /// Exact reason automatic merging refused the path.
    pub reason: MergeConflictReason,
    /// Canonical terms in side order: every sorted base ordinal, then main,
    /// then source. This is also the byte order of canonical term encodings.
    pub terms: Vec<ConflictTerm>,
}

/// A bounded deterministic set of path conflicts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeConflictSet {
    conflicts: Vec<PathMergeConflict>,
    clean_entries: BTreeMap<Vec<u8>, MergedEntry>,
}

impl MergeConflictSet {
    /// Conflicts in deterministic raw-byte lexicographic path order.
    pub fn conflicts(&self) -> &[PathMergeConflict] {
        &self.conflicts
    }

    /// Entries the automatic merge decided cleanly before conflicted paths were
    /// withheld.
    ///
    /// This is not a valid tree by itself: conflicted directories may be
    /// missing. Tier 2 replay uses it as the exact automatic-merge prefix when
    /// applying authorized resolutions, then validates the complete result.
    pub const fn clean_entries(&self) -> &BTreeMap<Vec<u8>, MergedEntry> {
        &self.clean_entries
    }

    /// Number of conflicted paths.
    pub fn len(&self) -> usize {
        self.conflicts.len()
    }

    /// Whether there are no conflicts. A conflict outcome never has zero
    /// conflicts; this predicate is provided for exhaustive callers.
    pub fn is_empty(&self) -> bool {
        self.conflicts.is_empty()
    }
}

/// The deterministic result of one merge invocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// A complete exact merged tree.
    Merged(MergedTree),
    /// Merge evidence for every conflicted path; main is not moved.
    Conflict(MergeConflictSet),
}

/// Stable machine-readable merge error kinds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum MergeErrorKind {
    /// A configured dimension was zero or internally inconsistent.
    InvalidLimits,
    /// The caller requested an unsupported merge engine version.
    UnsupportedEngineVersion,
    /// A raw path is malformed and was refused rather than normalized.
    InvalidPath,
    /// An entry has invalid evidence or payload shape.
    InvalidEntry,
    /// Parent/file structure is inconsistent or paths are duplicated.
    InvalidTreeShape,
    /// Base identifiers are empty, oversized, unsorted or duplicated.
    InvalidBaseOrdering,
    /// No signed k=2 merge row selects the path.
    MissingMergeMode,
    /// Equal-specificity signed k=2 merge rows disagree for the path.
    AmbiguousMergeMode,
    /// A k=2 merge row carries a value outside the closed mode dictionary.
    InvalidMergeMode,
    /// A path-count or base-count budget was exceeded.
    PathBudgetExceeded,
    /// A byte-count or output-size budget was exceeded.
    ByteBudgetExceeded,
    /// A line or dynamic-programming-cell budget was exceeded.
    DiffBudgetExceeded,
    /// The total deterministic work-unit budget was exceeded.
    WorkBudgetExceeded,
    /// The conflict-count budget was exceeded.
    ConflictBudgetExceeded,
    /// The implementation observed a state that its own invariants exclude.
    Internal,
}

/// A deterministic merge refusal. Conflict outcomes are not errors.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergeError {
    kind: MergeErrorKind,
    path: Option<Vec<u8>>,
}

impl MergeError {
    pub(crate) fn new(kind: MergeErrorKind) -> Self {
        Self { kind, path: None }
    }

    pub(crate) fn with_path(kind: MergeErrorKind, path: &[u8]) -> Self {
        Self {
            kind,
            path: Some(path.to_vec()),
        }
    }

    /// Stable machine-readable kind.
    pub const fn kind(&self) -> MergeErrorKind {
        self.kind
    }

    /// Exact path associated with the refusal, when one exists.
    pub fn path(&self) -> Option<&[u8]> {
        self.path.as_deref()
    }
}

impl fmt::Display for MergeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let code = match self.kind {
            MergeErrorKind::InvalidLimits => "ERR_MERGE_INVALID_LIMITS",
            MergeErrorKind::UnsupportedEngineVersion => "ERR_MERGE_UNSUPPORTED_ENGINE",
            MergeErrorKind::InvalidPath => "ERR_MERGE_INVALID_PATH",
            MergeErrorKind::InvalidEntry => "ERR_MERGE_INVALID_ENTRY",
            MergeErrorKind::InvalidTreeShape => "ERR_MERGE_INVALID_TREE",
            MergeErrorKind::InvalidBaseOrdering => "ERR_MERGE_INVALID_BASE_ORDER",
            MergeErrorKind::MissingMergeMode => "ERR_MERGE_MISSING_MODE",
            MergeErrorKind::AmbiguousMergeMode => "ERR_MERGE_AMBIGUOUS_MODE",
            MergeErrorKind::InvalidMergeMode => "ERR_MERGE_INVALID_MODE",
            MergeErrorKind::PathBudgetExceeded => "ERR_MERGE_PATH_BUDGET",
            MergeErrorKind::ByteBudgetExceeded => "ERR_MERGE_BYTE_BUDGET",
            MergeErrorKind::DiffBudgetExceeded => "ERR_MERGE_DIFF_BUDGET",
            MergeErrorKind::WorkBudgetExceeded => "ERR_MERGE_WORK_BUDGET",
            MergeErrorKind::ConflictBudgetExceeded => "ERR_MERGE_CONFLICT_BUDGET",
            MergeErrorKind::Internal => "ERR_MERGE_INTERNAL",
        };
        f.write_str(code)
    }
}

impl Error for MergeError {}

impl From<MergeError> for DomainError {
    fn from(value: MergeError) -> Self {
        let reason = match value.kind {
            MergeErrorKind::PathBudgetExceeded
            | MergeErrorKind::ByteBudgetExceeded
            | MergeErrorKind::DiffBudgetExceeded
            | MergeErrorKind::WorkBudgetExceeded
            | MergeErrorKind::ConflictBudgetExceeded => RefusalReason::BoundExceeded,
            MergeErrorKind::InvalidLimits
            | MergeErrorKind::UnsupportedEngineVersion
            | MergeErrorKind::InvalidPath
            | MergeErrorKind::InvalidEntry
            | MergeErrorKind::InvalidTreeShape
            | MergeErrorKind::InvalidBaseOrdering
            | MergeErrorKind::MissingMergeMode
            | MergeErrorKind::AmbiguousMergeMode
            | MergeErrorKind::InvalidMergeMode => RefusalReason::MalformedInput,
            MergeErrorKind::Internal => RefusalReason::MalformedInput,
        };
        DomainError::refused(reason)
    }
}

/// Resolves the signed k=2 merge mode for one exact path.
///
/// Specificity is exact literal path, then longest matching subtree prefix,
/// then catchall. Matching is byte equality only. Equal-specificity rows with
/// different modes are ambiguous and fail closed.
pub fn merge_mode_for_path(policy: &Policy, path: &[u8]) -> Result<PolicyMergeMode, MergeError> {
    let mut best: Option<(u8, usize, PolicyMergeMode)> = None;
    for rule in &policy.rules {
        let Rule::Merge { pattern, mode } = rule else {
            continue;
        };
        if !merge_pattern_matches(pattern, path) {
            continue;
        }
        let Some(decoded_mode) = PolicyMergeMode::from_policy_value(*mode) else {
            return Err(MergeError::with_path(
                MergeErrorKind::InvalidMergeMode,
                path,
            ));
        };
        let specificity = merge_pattern_specificity(pattern);
        match best {
            None => best = Some((specificity.0, specificity.1, decoded_mode)),
            Some((best_class, best_len, best_mode)) => {
                if specificity.0 > best_class
                    || (specificity.0 == best_class && specificity.1 > best_len)
                {
                    best = Some((specificity.0, specificity.1, decoded_mode));
                } else if specificity.0 == best_class
                    && specificity.1 == best_len
                    && decoded_mode != best_mode
                {
                    return Err(MergeError::with_path(
                        MergeErrorKind::AmbiguousMergeMode,
                        path,
                    ));
                }
            }
        }
    }
    best.map(|(_, _, mode)| mode)
        .ok_or_else(|| MergeError::with_path(MergeErrorKind::MissingMergeMode, path))
}

/// Merges a single-base snapshot using the default merge engine version.
pub fn merge3(
    base: &TreeSnapshot,
    main: &TreeSnapshot,
    source: &TreeSnapshot,
    policy: &Policy,
    limits: MergeLimits,
) -> Result<MergeOutcome, MergeError> {
    let base_snapshot = BaseSnapshot {
        entry_id: vec![0],
        tree: base.clone(),
    };
    merge_base_set(MergeInput {
        bases: std::slice::from_ref(&base_snapshot),
        main,
        source,
        policy,
        engine_version: MERGE_ENGINE_VERSION,
        limits,
    })
}

/// Executes one deterministic bounded base-set merge.
pub fn merge_base_set(input: MergeInput<'_>) -> Result<MergeOutcome, MergeError> {
    input.limits.validate()?;
    if !is_supported_merge_engine_version(input.engine_version) {
        return Err(MergeError::new(MergeErrorKind::UnsupportedEngineVersion));
    }
    validate_bases(input.bases, input.limits)?;
    validate_snapshot_budgets(&input, input.limits)?;

    let mut meter = WorkMeter::new(input.limits.max_work_units);
    let mut union_paths = BTreeSet::new();
    for base in input.bases {
        for path in base.tree.entries().keys() {
            meter.charge_len(path.len(), None)?;
            union_paths.insert(path.clone());
        }
    }
    for path in input.main.entries().keys() {
        meter.charge_len(path.len(), None)?;
        union_paths.insert(path.clone());
    }
    for path in input.source.entries().keys() {
        meter.charge_len(path.len(), None)?;
        union_paths.insert(path.clone());
    }

    let mut merged_entries = BTreeMap::new();
    let mut conflicts = Vec::new();
    for path in union_paths {
        meter.charge_len(path.len(), Some(&path))?;
        let mode = merge_mode_for_path(input.policy, &path)?;
        let base_states: Vec<Option<&TreeEntry>> = input
            .bases
            .iter()
            .map(|base| base.tree.get(&path))
            .collect();
        let main_state = input.main.get(&path);
        let source_state = input.source.get(&path);
        let decision = decide_path(
            &path,
            mode,
            &base_states,
            main_state,
            source_state,
            input.engine_version,
            input.limits,
            &mut meter,
        )?;
        match decision {
            PathDecision::Absent => {}
            PathDecision::Present(entry) => {
                merged_entries.insert(path.clone(), entry);
            }
            PathDecision::Conflict(reason) => {
                if conflicts.len() >= input.limits.max_conflicts {
                    return Err(MergeError::with_path(
                        MergeErrorKind::ConflictBudgetExceeded,
                        &path,
                    ));
                }
                conflicts.push(PathMergeConflict {
                    path: path.clone(),
                    reason,
                    terms: conflict_terms(&base_states, main_state, source_state),
                });
            }
        }
    }

    if conflicts.is_empty() {
        Ok(MergeOutcome::Merged(MergedTree::new(merged_entries)?))
    } else {
        Ok(MergeOutcome::Conflict(MergeConflictSet {
            conflicts,
            clean_entries: merged_entries,
        }))
    }
}

fn validate_path(path: &[u8]) -> Result<(), MergeError> {
    if crate::path::valid_exact_path(path) {
        Ok(())
    } else {
        Err(MergeError::with_path(MergeErrorKind::InvalidPath, path))
    }
}

fn validate_entry(entry: &TreeEntry, path: Option<&[u8]>) -> Result<(), MergeError> {
    let invalid = entry.object_digest.is_empty()
        || entry.object_digest.len() > MAX_OBJECT_DIGEST_BYTES
        || (entry.mode == TreeObjectMode::Directory && !entry.bytes.is_empty());
    if invalid {
        Err(match path {
            Some(path) => MergeError::with_path(MergeErrorKind::InvalidEntry, path),
            None => MergeError::new(MergeErrorKind::InvalidEntry),
        })
    } else {
        Ok(())
    }
}

fn validate_hierarchy<E>(
    entries: &BTreeMap<Vec<u8>, E>,
    mode_of: impl Fn(&E) -> TreeObjectMode,
) -> Result<(), MergeError> {
    for path in entries.keys() {
        validate_path(path)?;
        for (index, byte) in path.iter().enumerate() {
            if *byte != b'/' {
                continue;
            }
            let Some(parent) = path.get(..index) else {
                return Err(MergeError::with_path(
                    MergeErrorKind::InvalidTreeShape,
                    path,
                ));
            };
            match entries.get(parent) {
                Some(parent_entry) if mode_of(parent_entry) == TreeObjectMode::Directory => {}
                Some(_) | None => {
                    return Err(MergeError::with_path(
                        MergeErrorKind::InvalidTreeShape,
                        path,
                    ));
                }
            }
        }
    }
    Ok(())
}

fn validate_bases(bases: &[BaseSnapshot], limits: MergeLimits) -> Result<(), MergeError> {
    if bases.len() > limits.max_bases {
        return Err(MergeError::new(MergeErrorKind::PathBudgetExceeded));
    }
    for base in bases {
        if base.entry_id.is_empty() || base.entry_id.len() > MAX_OBJECT_DIGEST_BYTES {
            return Err(MergeError::new(MergeErrorKind::InvalidBaseOrdering));
        }
    }
    for pair in bases.windows(2) {
        let Some(left) = pair.first() else {
            return Err(MergeError::new(MergeErrorKind::Internal));
        };
        let Some(right) = pair.get(1) else {
            return Err(MergeError::new(MergeErrorKind::Internal));
        };
        if compare_entry_ids(&left.entry_id, &right.entry_id) != std::cmp::Ordering::Less {
            return Err(MergeError::new(MergeErrorKind::InvalidBaseOrdering));
        }
    }
    Ok(())
}

fn validate_snapshot_budgets(
    input: &MergeInput<'_>,
    limits: MergeLimits,
) -> Result<(), MergeError> {
    let mut total_bytes = 0usize;
    let mut validate_one = |snapshot: &TreeSnapshot| -> Result<(), MergeError> {
        if snapshot.len() > limits.max_paths_per_snapshot {
            return Err(MergeError::new(MergeErrorKind::PathBudgetExceeded));
        }
        for entry in snapshot.entries().values() {
            if entry.bytes.len() > limits.max_file_bytes {
                return Err(MergeError::new(MergeErrorKind::ByteBudgetExceeded));
            }
            total_bytes = total_bytes.saturating_add(entry.bytes.len());
        }
        Ok(())
    };
    for base in input.bases {
        validate_one(&base.tree)?;
    }
    validate_one(input.main)?;
    validate_one(input.source)?;
    if total_bytes > limits.max_total_input_bytes {
        Err(MergeError::new(MergeErrorKind::ByteBudgetExceeded))
    } else {
        Ok(())
    }
}

fn merge_pattern_matches(pattern: &[u8], path: &[u8]) -> bool {
    if pattern == b"**" {
        return true;
    }
    if let Some(prefix) = pattern.strip_suffix(b"/**") {
        return path.len() > prefix.len()
            && path.starts_with(prefix)
            && path.get(prefix.len()) == Some(&b'/');
    }
    pattern == path
}

fn merge_pattern_specificity(pattern: &[u8]) -> (u8, usize) {
    if pattern == b"**" {
        (0, 0)
    } else if let Some(prefix) = pattern.strip_suffix(b"/**") {
        (1, prefix.len())
    } else {
        (2, pattern.len())
    }
}

fn same_state(left: Option<&TreeEntry>, right: Option<&TreeEntry>) -> bool {
    match (left, right) {
        (None, None) => true,
        (Some(left), Some(right)) => left.mode == right.mode && left.bytes == right.bytes,
        _ => false,
    }
}

fn uniform_base_state<'a>(base_states: &[Option<&'a TreeEntry>]) -> Option<Option<&'a TreeEntry>> {
    if base_states.is_empty() {
        return Some(None);
    }
    let first = base_states.first().copied().unwrap_or(None);
    if base_states.iter().all(|state| same_state(*state, first)) {
        Some(first)
    } else {
        None
    }
}

pub(crate) enum PathDecision {
    Absent,
    Present(MergedEntry),
    Conflict(MergeConflictReason),
}

impl fmt::Debug for PathDecision {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Absent => f.write_str("Absent"),
            Self::Present(_) => f.write_str("Present(..)"),
            Self::Conflict(reason) => write!(f, "Conflict({reason:?})"),
        }
    }
}

fn selected_decision(state: Option<&TreeEntry>) -> PathDecision {
    match state {
        None => PathDecision::Absent,
        Some(entry) => PathDecision::Present(MergedEntry {
            mode: entry.mode,
            bytes: entry.bytes.clone(),
        }),
    }
}

#[allow(clippy::too_many_arguments)]
fn decide_path(
    path: &[u8],
    mode: PolicyMergeMode,
    base_states: &[Option<&TreeEntry>],
    main_state: Option<&TreeEntry>,
    source_state: Option<&TreeEntry>,
    engine_version: u32,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<PathDecision, MergeError> {
    let mut comparison_bytes = 0usize;
    for entry in base_states
        .iter()
        .copied()
        .chain([main_state, source_state])
        .flatten()
    {
        comparison_bytes = comparison_bytes
            .saturating_add(entry.bytes.len())
            .saturating_add(entry.object_digest.len());
    }
    meter.charge_len(comparison_bytes, Some(path))?;
    let unchanged_everywhere = same_state(main_state, source_state)
        && base_states
            .iter()
            .all(|base_state| same_state(*base_state, main_state));
    if unchanged_everywhere {
        return Ok(selected_decision(main_state));
    }
    if same_state(main_state, source_state) {
        return Ok(selected_decision(main_state));
    }
    let Some(uniform_base) = uniform_base_state(base_states) else {
        return Ok(PathDecision::Conflict(MergeConflictReason::DivergentBases));
    };
    if let Some(base) = uniform_base
        && base.mode == TreeObjectMode::Directory
    {
        let delete_versus_subtree_edit = match (main_state, source_state) {
            (None, Some(retained)) | (Some(retained), None) => {
                retained.mode == TreeObjectMode::Directory
                    && retained.object_digest != base.object_digest
            }
            _ => false,
        };
        if delete_versus_subtree_edit {
            return Ok(PathDecision::Conflict(MergeConflictReason::DeleteModify));
        }
    }
    if same_state(source_state, uniform_base) {
        return Ok(selected_decision(main_state));
    }
    if mode == PolicyMergeMode::ConflictAlways {
        return Ok(PathDecision::Conflict(MergeConflictReason::ForcedByPolicy));
    }
    if same_state(main_state, uniform_base) {
        return Ok(selected_decision(source_state));
    }
    merge_divergent_states(
        path,
        mode,
        uniform_base,
        main_state,
        source_state,
        engine_version,
        limits,
        meter,
    )
}

#[allow(clippy::too_many_arguments)]
fn merge_divergent_states(
    path: &[u8],
    policy_mode: PolicyMergeMode,
    base_state: Option<&TreeEntry>,
    main_state: Option<&TreeEntry>,
    source_state: Option<&TreeEntry>,
    engine_version: u32,
    limits: MergeLimits,
    meter: &mut WorkMeter,
) -> Result<PathDecision, MergeError> {
    if base_state.is_none() {
        return Ok(PathDecision::Conflict(MergeConflictReason::AddAdd));
    }
    if main_state.is_none() || source_state.is_none() {
        return Ok(PathDecision::Conflict(MergeConflictReason::DeleteModify));
    }
    let Some(base) = base_state else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    let Some(main) = main_state else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    let Some(source) = source_state else {
        return Err(MergeError::new(MergeErrorKind::Internal));
    };
    if main.mode != source.mode {
        let reason =
            if main.mode == TreeObjectMode::Directory || source.mode == TreeObjectMode::Directory {
                MergeConflictReason::PathConflict
            } else {
                MergeConflictReason::ModeConflict
            };
        return Ok(PathDecision::Conflict(reason));
    }
    match main.mode {
        TreeObjectMode::Directory => Err(MergeError::new(MergeErrorKind::Internal)),
        TreeObjectMode::Symlink => Ok(PathDecision::Conflict(MergeConflictReason::SymlinkOpaque)),
        TreeObjectMode::GitLink => Ok(PathDecision::Conflict(MergeConflictReason::GitLinkOpaque)),
        TreeObjectMode::Blob | TreeObjectMode::Executable => match policy_mode {
            PolicyMergeMode::BinaryOpaque => {
                Ok(PathDecision::Conflict(MergeConflictReason::BinaryOpaque))
            }
            PolicyMergeMode::ConflictAlways => {
                Ok(PathDecision::Conflict(MergeConflictReason::ForcedByPolicy))
            }
            PolicyMergeMode::TextUtf8 => {
                merge_text_entries(path, base, main, source, engine_version, limits, meter)
            }
        },
    }
}

fn conflict_terms(
    base_states: &[Option<&TreeEntry>],
    main_state: Option<&TreeEntry>,
    source_state: Option<&TreeEntry>,
) -> Vec<ConflictTerm> {
    let mut terms = Vec::new();
    for (index, state) in base_states.iter().enumerate() {
        let ordinal = u64::try_from(index.saturating_add(1)).unwrap_or(u64::MAX);
        terms.push(conflict_term(ConflictSide::Base, ordinal, *state));
    }
    terms.push(conflict_term(ConflictSide::Main, 0, main_state));
    terms.push(conflict_term(ConflictSide::Source, 0, source_state));
    terms
}

fn conflict_term(side: ConflictSide, base_ordinal: u64, state: Option<&TreeEntry>) -> ConflictTerm {
    match state {
        None => ConflictTerm {
            side,
            base_ordinal,
            mode: ConflictMode::AbsentOrEmpty,
            object_digest: Vec::new(),
        },
        Some(entry) => ConflictTerm {
            side,
            base_ordinal,
            mode: entry.mode.conflict_mode(),
            object_digest: entry.object_digest.clone(),
        },
    }
}
