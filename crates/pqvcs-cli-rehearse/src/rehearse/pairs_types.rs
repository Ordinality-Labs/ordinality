//! Value types of the pairwise rehearsal (`pqvcs/rehearsal/v1`, stage `pairs`).

use super::plan_types::{ConflictGraph, GroupReport, WavePlan};
use super::types::{Source, State};

/// What the rehearsal did with one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CandidateState {
    /// Integrated onto the base without conflict; takes part in pairs.
    Rehearsed,
    /// Its own integration onto the base conflicts; it joins no pair.
    ConflictsWithBase,
    /// Not available, or its objects could not be read; it joins no pair.
    Unavailable,
}

impl CandidateState {
    /// Returns the canonical lowercase label for this candidate state.
    pub fn label(self) -> &'static str {
        match self {
            Self::Rehearsed => "rehearsed",
            Self::ConflictsWithBase => "conflicts-with-base",
            Self::Unavailable => "unavailable",
        }
    }
}

/// One conflicted path and what kind of conflict it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConflictInfo {
    /// The path, escaped for display.
    pub path: String,
    /// `add-add`, `modify-delete`, `content`, and so on.
    pub kind: &'static str,
}

/// One row of the candidate list.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct CandidateRow {
    pub source: Source,
    pub name: String,
    pub head: Option<String>,
    /// The inventory's availability state.
    pub availability: State,
    pub state: CandidateState,
    pub reason: Option<String>,
    /// Conflicts with the base, for `conflicts-with-base`.
    pub conflicts: Vec<ConflictInfo>,
}

/// How a pair came out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PairClass {
    /// No shared path, merged cleanly.
    CleanDisjoint,
    /// Shared paths, merged cleanly: file overlap without a true conflict.
    CleanOverlap,
    /// The merge recorded conflicts.
    Conflict,
    /// The merge failed for a reason other than a conflict.
    Error,
}

impl PairClass {
    /// Returns the canonical lowercase label for this pair classification.
    pub fn label(self) -> &'static str {
        match self {
            Self::CleanDisjoint => "clean-disjoint",
            Self::CleanOverlap => "clean-overlap",
            Self::Conflict => "conflict",
            Self::Error => "error",
        }
    }
}

/// One unordered pair of rehearsed candidates, `a` before `b`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct PairRow {
    /// Index into the candidate list.
    pub a: usize,
    /// Index into the candidate list, greater than `a`.
    pub b: usize,
    pub class: PairClass,
    /// Paths both candidates changed, escaped and sorted.
    pub shared_paths: Vec<String>,
    /// Conflicted paths of the merge, sorted by path.
    pub conflicts: Vec<ConflictInfo>,
    /// Why the merge failed, for `error`.
    pub error: Option<String>,
}

/// The pinned base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BasePin {
    /// Resolved base head identifier (ord revision or Git OID).
    pub head: String,
    /// Canonical tree digest of the base head.
    pub tree: String,
}

/// Whether every pair was attempted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Completion {
    /// All requested merges completed within the overlay budget.
    Complete,
    /// Stopped early; the pairs listed are the ones finished.
    Incomplete(String),
}

/// Result of rehearsing one sibling candidate against the target branch on a shared base.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiblingRehearsalRow {
    /// Sibling spec supplied via `--against`.
    pub spec: String,
    /// Resolved head identifier, if available.
    pub head: Option<String>,
    /// Integration state of the sibling onto the base.
    pub state: CandidateState,
    /// Pairwise merge classification against the target branch, when both integrated cleanly.
    pub pair_class: Option<PairClass>,
    /// Paths changed by both the target branch and this sibling, sorted and escaped.
    pub shared_paths: Vec<String>,
    /// Conflicted paths (either against base or in the pairwise merge), sorted.
    pub conflicts: Vec<ConflictInfo>,
    /// Reason for unavailability or merge error, if any.
    pub reason: Option<String>,
}

/// Read-only in-memory merge rehearsal result for one target branch and optional siblings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BranchRehearsalReport {
    /// Pinned base head and tree digest, if the base could be resolved.
    pub base: Option<BasePin>,
    /// Resolved target head identifier, if available.
    pub head: Option<String>,
    /// Whether rehearsal completed or stopped due to missing inputs or overlay cap.
    pub completion: Completion,
    /// Integration state of the target branch onto the base.
    pub head_state: CandidateState,
    /// Reason when `head_state` is not [`CandidateState::Rehearsed`].
    pub head_reason: Option<String>,
    /// Conflicts found when integrating the target branch onto the base.
    pub base_conflicts: Vec<ConflictInfo>,
    /// Pairwise rehearsal results against each `--against` sibling candidate.
    pub siblings: Vec<SiblingRehearsalRow>,
}

/// The whole result.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub struct Rehearsal {
    pub base: BasePin,
    pub completion: Completion,
    pub cap_bytes: u64,
    pub candidates: Vec<CandidateRow>,
    pub pairs: Vec<PairRow>,
    /// Populated by full-stage `ord rehearse plan`; `None` for `stage: "pairs"`.
    pub groups: Option<GroupReport>,
    /// Populated by full-stage `ord rehearse plan`; `None` for `stage: "pairs"`.
    pub graph: Option<ConflictGraph>,
    /// Populated by full-stage `ord rehearse plan`; `None` for `stage: "pairs"`.
    pub waves: Option<WavePlan>,
}

impl Rehearsal {
    /// How many pairs have `class`.
    pub(crate) fn count(&self, class: PairClass) -> usize {
        self.pairs.iter().filter(|pair| pair.class == class).count()
    }
}
