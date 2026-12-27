//! Value types of the pairwise rehearsal (`pqvcs/rehearsal/v1`, stage `pairs`).

use super::plan_types::{ConflictGraph, GroupReport, WavePlan};
use super::types::{Source, State};

/// What the rehearsal did with one candidate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[doc(hidden)]
pub enum CandidateState {
    /// Integrated onto the base without conflict; takes part in pairs.
    Rehearsed,
    /// Its own integration onto the base conflicts; it joins no pair.
    ConflictsWithBase,
    /// Not available, or its objects could not be read; it joins no pair.
    Unavailable,
}

impl CandidateState {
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
#[doc(hidden)]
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
#[doc(hidden)]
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
#[doc(hidden)]
pub struct BasePin {
    pub head: String,
    pub tree: String,
}

/// Whether every pair was attempted.
#[derive(Debug, Clone, PartialEq, Eq)]
#[doc(hidden)]
pub enum Completion {
    Complete,
    /// Stopped early; the pairs listed are the ones finished.
    Incomplete(String),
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
    pub fn count(&self, class: PairClass) -> usize {
        self.pairs.iter().filter(|pair| pair.class == class).count()
    }
}
