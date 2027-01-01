//! Value types for full-stage rehearsal (`groups`, `graph`, `waves`) and
//! digest-bound repair packages (`pqvcs/repair-package/v1`).
//!
//! Kept separate from `pairs_types.rs` so the pairwise enum contract stays
//! unchanged and backward-compatible with `stage: "pairs"`.

use super::pairs_types::{CandidateState, ConflictInfo};
use super::types::Source;

/// Classification of one bounded aggregate group simulation (R6).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum GroupClass {
    /// Every tested order merged cleanly to the exact same tree.
    Clean,
    /// Every tested order conflicted, even though all pairs were clean.
    Conflict,
    /// Some orders merged cleanly and other orders conflicted.
    OrderDependentConflict,
    /// Every tested order merged cleanly, but different orders produced
    /// different result trees.
    DivergentTrees,
    /// A merge engine error occurred while testing the group.
    Error,
}

impl GroupClass {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::Clean => "clean",
            Self::Conflict => "conflict",
            Self::OrderDependentConflict => "order-dependent-conflict",
            Self::DivergentTrees => "divergent-trees",
            Self::Error => "error",
        }
    }
}

/// Result of merging one group in one deterministic order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct OrderOutcome {
    /// Candidate indices in the order they were integrated.
    pub order: Vec<usize>,
    /// Candidate labels (`source:name`) in the same order.
    pub order_keys: Vec<String>,
    /// `"clean"`, `"conflict"`, or `"error"`.
    pub outcome: &'static str,
    /// Resulting tree ID when `outcome == "clean"`.
    pub tree: Option<String>,
    /// Conflicted paths when `outcome == "conflict"`.
    pub conflicts: Vec<ConflictInfo>,
    /// Engine error message when `outcome == "error"`.
    pub error: Option<String>,
}

/// One simulated group of pairwise-clean, path-connected candidates.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupRow {
    /// Deterministic key (`<label>+<label>+...` in sorted index order).
    pub key: String,
    /// Sorted candidate indices belonging to this group.
    pub members: Vec<usize>,
    /// Overall group classification.
    pub class: GroupClass,
    /// Per-order outcomes in deterministic order.
    pub orders: Vec<OrderOutcome>,
    /// Distinct clean tree IDs produced across orders, sorted.
    pub distinct_trees: Vec<String>,
    /// Union of conflicted paths across all conflicting orders, sorted.
    pub conflicts: Vec<ConflictInfo>,
}

/// Declared budgets for R6 group simulation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupBudget {
    /// Maximum group size (`--group-size`, default 3, max 8).
    pub group_size: usize,
    /// Requested order count (`--orders`), or `None` for "each candidate last once".
    pub orders_limit: Option<usize>,
    /// Maximum number of groups to simulate (`--max-groups`, default 512).
    pub max_groups: usize,
}

/// Complete R6 aggregate group simulation report.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GroupReport {
    pub budget: GroupBudget,
    pub simulated: Vec<GroupRow>,
    /// Deterministic keys of groups not simulated because a budget or cap stopped execution.
    pub skipped_groups: Vec<String>,
}

impl GroupReport {
    /// Count simulated groups with the given class.
    pub(crate) fn count(&self, class: GroupClass) -> usize {
        self.simulated
            .iter()
            .filter(|row| row.class == class)
            .count()
    }
}

/// Why an edge exists between two candidates in the conflict graph (R7).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum GraphEdgeKind {
    PairConflict,
    GroupConflict,
    OrderDependentConflict,
    OrderEffect,
}

impl GraphEdgeKind {
    pub(crate) fn label(self) -> &'static str {
        match self {
            Self::PairConflict => "pair-conflict",
            Self::GroupConflict => "group-conflict",
            Self::OrderDependentConflict => "order-dependent-conflict",
            Self::OrderEffect => "order-effect",
        }
    }
}

/// One piece of evidence supporting a conflict-graph edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct EdgeEvidence {
    pub kind: GraphEdgeKind,
    /// Conflicted paths (for pair or group conflicts), sorted.
    pub paths: Vec<String>,
    /// Group key (for group conflicts or order effects).
    pub group: Option<String>,
    /// Triggering orders as formatted strings (e.g. `"a -> b -> c"`).
    pub orders: Vec<String>,
}

/// One node in the conflict graph (every `available` candidate).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GraphNode {
    pub index: usize,
    pub state: CandidateState,
}

/// One undirected edge in the conflict graph (`a < b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct GraphEdge {
    pub a: usize,
    pub b: usize,
    pub evidence: Vec<EdgeEvidence>,
}

/// Pure conflict graph built from rehearsed results (R7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConflictGraph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

/// One candidate placed into a repair wave with a one-line explanation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WavePlacement {
    pub index: usize,
    pub explanation: String,
}

/// One repair wave (1-indexed).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WaveRow {
    pub wave: usize,
    pub members: Vec<WavePlacement>,
    /// Whether the wave passed aggregate merge verification as one group.
    pub verified: bool,
    /// Resulting aggregate tree ID when `verified == true`.
    pub tree: Option<String>,
}

/// Record of a proposed wave that failed aggregate verification and was split.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WaveSplit {
    pub original_wave: usize,
    pub moved_candidate: usize,
    pub into_wave: usize,
    pub reason: String,
    pub conflicts: Vec<ConflictInfo>,
}

/// A candidate kept outside all repair waves (`unavailable` or `conflicts-with-base`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ExcludedCandidate {
    pub index: usize,
    pub state: CandidateState,
    pub reason: Option<String>,
}

/// Complete R7 repair-wave plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WavePlan {
    /// Declared deterministic placement rule.
    pub rule: &'static str,
    /// Explicit statement that the greedy rule is deterministic, not globally optimal.
    pub note: &'static str,
    /// Number of waves under the real-conflict rule (after aggregate verification/splitting).
    pub real_conflict_waves: usize,
    /// Number of waves that file overlap alone would give under the same greedy rule.
    pub file_overlap_waves: usize,
    pub waves: Vec<WaveRow>,
    pub splits: Vec<WaveSplit>,
    pub excluded: Vec<ExcludedCandidate>,
}

/// One conflicting neighbor referenced by a repair package (R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ConflictingCandidate {
    pub source: Source,
    pub name: String,
    pub head: String,
    pub wave: Option<usize>,
    pub paths: Vec<String>,
    pub reason: String,
}

/// Digest binding for one head commit or revision (R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct HeadDigest {
    pub name: String,
    pub head: String,
    pub digest: String,
}

/// Digest bindings verifying every input of a repair package (R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct PackageDigests {
    pub hash_algorithm: String,
    pub base_head: String,
    pub base_tree: String,
    pub candidate_head: String,
    pub conflicting_heads: Vec<HeadDigest>,
    /// SHA-384 digest of the `--from-rehearsal` file bytes when loaded from a file.
    pub rehearsal_sha384: Option<String>,
    /// SHA-384 digest of the companion `--resolution-bundle` file bytes when emitted.
    pub resolution_bundle_sha384: Option<String>,
}

/// Advice-only, digest-bound repair package (`pqvcs/repair-package/v1`, R8).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RepairPackage {
    pub base_head: String,
    pub base_tree: String,
    pub base_hash_algorithm: String,
    pub candidate_source: Source,
    pub candidate_name: String,
    pub candidate_head: String,
    pub candidate_state: CandidateState,
    pub conflicting_candidates: Vec<ConflictingCandidate>,
    pub conflicts: Vec<ConflictInfo>,
    pub wave: Option<usize>,
    pub wave_explanation: Option<String>,
    pub suggested_order: Vec<String>,
    /// Caller-provided `--check` commands only; never inferred.
    pub checks: Vec<String>,
    pub digests: PackageDigests,
}
