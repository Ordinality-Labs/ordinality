//! Deterministic DAG merge-base enumeration (task 2.6).
//!
//! The merge verifier must recompute a base set rather than trust the bases
//! carried by `merge-record/v1`.  This module performs that independent
//! recomputation over an authenticated parent relation supplied by the caller.
//! Edges point from a revision/entry to its parents.  Given two heads, the
//! result is the set of common ancestors that are not themselves ancestors of
//! another common ancestor: the maximal common ancestors, or merge bases.
//!
//! Enumeration is deliberately sans-I/O.  [`DagLookup`] is a synchronous,
//! pure lookup over objects that an adapter has already authenticated and
//! decoded.  A lookup miss is proof incompleteness, not evidence that the DAG
//! has no base: [`maximal_common_bases`] returns
//! [`DagBaseErrorKind::Incomplete`] for a missing reachable node and never
//! silently degrades that case to an empty list.  A genuinely disconnected but
//! complete DAG may still produce an empty list; that is a different result.
//!
//! Canonical input keeps the walk deterministic.  Every parent list must be
//! strictly ordered by the same encoded-byte ordering used for
//! `L(B(Entry_ID))` in `merge-record/v1`: first length, then bytes.  Equal or
//! decreasing adjacent parents are refused instead of being normalized.  The
//! returned bases are unique and sorted in that order.  In particular, the
//! output is independent of the order in which the two head arguments are
//! supplied.
//!
//! Traversal is bounded in two dimensions.  `max_nodes` caps the distinct
//! nodes that may be loaded, and `max_edge_traversals` charges every edge
//! examination in every deterministic pass (canonical validation, reachability
//! depth-first walk, and ancestry propagation).  The edge bound is therefore a
//! conservative work-unit budget, not a count of distinct edges.  Cycles are
//! detected with a grey/black depth-first marking walk before ancestry is
//! propagated; cyclic input is never treated as a partial DAG.

use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::fmt;

use pqvcs_server_error::error::{DomainError, RefusalReason};

/// Default maximum number of distinct DAG nodes loaded for one enumeration.
pub const DEFAULT_MAX_DAG_NODES: usize = 65_536;
/// Default maximum number of edge examinations across all enumeration passes.
pub const DEFAULT_MAX_DAG_EDGE_TRAVERSALS: usize = 262_144;

/// Pure authenticated lookup of a node's parent list.
///
/// Implementations must be deterministic and total for the lifetime of one
/// enumeration: the same node ID must not produce different parent lists on
/// repeated calls.  They return `None` exactly when the node is unavailable.
/// Malformed or unauthenticated objects must be rejected by the adapter before
/// they are presented as DAG edges; this module validates only the canonical
/// parent ordering needed for deterministic traversal.
///
/// The owned return type intentionally permits adapters that decode parent
/// lists from immutable objects on demand.  Lookup remains synchronous and
/// performs no I/O inside this crate.
pub trait DagLookup {
    /// Returns the canonical sorted unique parent IDs for `node`, or `None`
    /// when that node is missing.
    fn parents(&mut self, node: &[u8]) -> Option<Vec<Vec<u8>>>;
}

impl<F> DagLookup for F
where
    F: FnMut(&[u8]) -> Option<Vec<Vec<u8>>>,
{
    fn parents(&mut self, node: &[u8]) -> Option<Vec<Vec<u8>>> {
        self(node)
    }
}

/// Bounds applied to one DAG-base enumeration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DagLimits {
    max_nodes: usize,
    max_edge_traversals: usize,
}

impl DagLimits {
    /// Constructs nonzero limits.
    ///
    /// `max_nodes` counts each distinct node once.  `max_edge_traversals` is a
    /// work budget and counts an edge each time a deterministic pass examines
    /// it, including validation, reachability and propagation passes.
    pub fn new(max_nodes: usize, max_edge_traversals: usize) -> Result<Self, DomainError> {
        if max_nodes == 0 || max_edge_traversals == 0 {
            Err(DomainError::refused(RefusalReason::BoundExceeded))
        } else {
            Ok(Self {
                max_nodes,
                max_edge_traversals,
            })
        }
    }

    /// Conservative interface defaults.  Operations with a tighter sizing
    /// decision should construct explicit limits instead of relying on these.
    pub fn interface_default() -> Self {
        Self {
            max_nodes: DEFAULT_MAX_DAG_NODES,
            max_edge_traversals: DEFAULT_MAX_DAG_EDGE_TRAVERSALS,
        }
    }

    /// Maximum distinct nodes that may be loaded.
    pub const fn max_nodes(self) -> usize {
        self.max_nodes
    }

    /// Maximum edge examinations across all passes.
    pub const fn max_edge_traversals(self) -> usize {
        self.max_edge_traversals
    }
}

impl Default for DagLimits {
    fn default() -> Self {
        Self::interface_default()
    }
}

/// Why DAG-base enumeration failed closed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum DagBaseErrorKind {
    /// A reachable node is missing.  This is a proof state, never an empty base.
    Incomplete,
    /// A parent edge closes a cycle.
    Cycle,
    /// A parent list decreases at the reported index.
    UnsortedParents,
    /// A parent list repeats an ID at the reported index.
    DuplicateParent,
    /// Loading one more distinct node would exceed the node budget.
    NodeBudgetExceeded,
    /// Examining one more edge would exceed the edge-traversal work budget.
    EdgeBudgetExceeded,
    /// An internal enumeration invariant failed.
    Internal,
}

impl DagBaseErrorKind {
    /// Stable machine-readable error code.
    pub const fn code(self) -> &'static str {
        match self {
            Self::Incomplete => "ERR_DAG_INCOMPLETE",
            Self::Cycle => "ERR_DAG_CYCLE",
            Self::UnsortedParents => "ERR_DAG_UNSORTED_PARENTS",
            Self::DuplicateParent => "ERR_DAG_DUPLICATE_PARENT",
            Self::NodeBudgetExceeded | Self::EdgeBudgetExceeded => "ERR_DAG_BUDGET_EXCEEDED",
            Self::Internal => "ERR_DAG_INTERNAL",
        }
    }
}

impl fmt::Display for DagBaseErrorKind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.code())
    }
}

/// Exact deterministic failure returned by base enumeration.
///
/// The meaning of `node` and `related` depends on the kind:
///
/// - `Incomplete`: `node` is the missing ID.  When it was missing as a parent,
///   `related` is the node that named it and `parent_index` is that parent's
///   index.  For a missing head, both are absent.
/// - `Cycle`: `node` is the node whose parent edge was being followed,
///   `related` is the grey ancestor reached by that edge, and `parent_index`
///   is the edge index.
/// - `UnsortedParents` and `DuplicateParent`: `node` owns the parent list,
///   `related` is the offending parent at `parent_index`.
/// - Budget errors: `node` is the node being loaded or whose edge was being
///   examined when the budget was exhausted.
///
/// The raw IDs are available through accessors for comparison and evidence
/// indexing, but are deliberately omitted from `Display` so binary digests do
/// not become uncontrolled diagnostic text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DagBaseError {
    kind: DagBaseErrorKind,
    node: Vec<u8>,
    related: Option<Vec<u8>>,
    parent_index: Option<usize>,
}

impl DagBaseError {
    fn new(
        kind: DagBaseErrorKind,
        node: &[u8],
        related: Option<&[u8]>,
        parent_index: Option<usize>,
    ) -> Self {
        Self {
            kind,
            node: node.to_vec(),
            related: related.map(<[u8]>::to_vec),
            parent_index,
        }
    }

    /// The failure kind.
    pub const fn kind(&self) -> DagBaseErrorKind {
        self.kind
    }

    /// The decisive node for this failure.
    pub fn node(&self) -> &[u8] {
        &self.node
    }

    /// Contextual node, when one exists.
    pub fn related(&self) -> Option<&[u8]> {
        self.related.as_deref()
    }

    /// Zero-based parent index decisive for the failure, when applicable.
    pub const fn parent_index(&self) -> Option<usize> {
        self.parent_index
    }

    /// Whether this failure is the incomplete-proof state.
    pub const fn is_incomplete(&self) -> bool {
        matches!(self.kind, DagBaseErrorKind::Incomplete)
    }

    /// Whether either traversal budget was exhausted.
    pub const fn is_budget_exceeded(&self) -> bool {
        matches!(
            self.kind,
            DagBaseErrorKind::NodeBudgetExceeded | DagBaseErrorKind::EdgeBudgetExceeded
        )
    }
}

impl fmt::Display for DagBaseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.kind.code())?;
        if let Some(index) = self.parent_index {
            write!(f, " at parent index {index}")?;
        }
        Ok(())
    }
}

impl std::error::Error for DagBaseError {}

/// Canonical ordering of an encoded `B(Entry_ID)` payload.
///
/// Because `B(x)` is a four-byte big-endian length followed by `x`, byte-string
/// payload order is length first and then lexicographic byte order.  Repository
/// Entry_IDs normally have one fixed digest width, where this is simply byte
/// order; defining the mixed-length case keeps malformed or transitional inputs
/// deterministic too.
pub fn compare_entry_ids(left: &[u8], right: &[u8]) -> Ordering {
    left.len().cmp(&right.len()).then_with(|| left.cmp(right))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mark {
    Grey,
    Black,
}

#[derive(Debug, Clone, Copy)]
struct EdgeMeter {
    used: usize,
    maximum: usize,
}

impl EdgeMeter {
    const fn new(maximum: usize) -> Self {
        Self { used: 0, maximum }
    }

    fn examine(&mut self, node: &[u8], parent_index: Option<usize>) -> Result<(), DagBaseError> {
        if self.used >= self.maximum {
            return Err(DagBaseError::new(
                DagBaseErrorKind::EdgeBudgetExceeded,
                node,
                None,
                parent_index,
            ));
        }
        self.used = self.used.saturating_add(1);
        Ok(())
    }
}

struct Loader<'a> {
    lookup: &'a mut dyn DagLookup,
    limits: DagLimits,
    meter: EdgeMeter,
    nodes: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    marks: BTreeMap<Vec<u8>, Mark>,
    postorder: Vec<Vec<u8>>,
}

#[derive(Debug)]
struct LoadedDag {
    nodes: BTreeMap<Vec<u8>, Vec<Vec<u8>>>,
    children_first: Vec<Vec<u8>>,
    meter: EdgeMeter,
}

impl<'a> Loader<'a> {
    fn new(lookup: &'a mut dyn DagLookup, limits: DagLimits) -> Self {
        Self {
            lookup,
            limits,
            meter: EdgeMeter::new(limits.max_edge_traversals()),
            nodes: BTreeMap::new(),
            marks: BTreeMap::new(),
            postorder: Vec::new(),
        }
    }

    fn load(mut self, roots: &[Vec<u8>]) -> Result<LoadedDag, DagBaseError> {
        for root in roots {
            if self.marks.get(root.as_slice()) == Some(&Mark::Black) {
                continue;
            }
            self.depth_first_validate(root)?;
        }
        let mut children_first = self.postorder;
        children_first.reverse();
        Ok(LoadedDag {
            nodes: self.nodes,
            children_first,
            meter: self.meter,
        })
    }

    fn load_node(
        &mut self,
        node: &[u8],
        related: Option<&[u8]>,
        parent_index: Option<usize>,
    ) -> Result<(), DagBaseError> {
        if self.nodes.len() >= self.limits.max_nodes() {
            return Err(DagBaseError::new(
                DagBaseErrorKind::NodeBudgetExceeded,
                node,
                related,
                parent_index,
            ));
        }
        let parents = self.lookup.parents(node).ok_or_else(|| {
            DagBaseError::new(DagBaseErrorKind::Incomplete, node, related, parent_index)
        })?;

        let mut previous: Option<&[u8]> = None;
        for (index, parent) in parents.iter().enumerate() {
            self.meter.examine(node, Some(index))?;
            if let Some(previous_parent) = previous {
                match compare_entry_ids(previous_parent, parent) {
                    Ordering::Less => {}
                    Ordering::Equal => {
                        return Err(DagBaseError::new(
                            DagBaseErrorKind::DuplicateParent,
                            node,
                            Some(parent),
                            Some(index),
                        ));
                    }
                    Ordering::Greater => {
                        return Err(DagBaseError::new(
                            DagBaseErrorKind::UnsortedParents,
                            node,
                            Some(parent),
                            Some(index),
                        ));
                    }
                }
            }
            previous = Some(parent.as_slice());
        }

        self.nodes.insert(node.to_vec(), parents);
        self.marks.insert(node.to_vec(), Mark::Grey);
        Ok(())
    }

    fn depth_first_validate(&mut self, root: &[u8]) -> Result<(), DagBaseError> {
        if !self.nodes.contains_key(root) {
            self.load_node(root, None, None)?;
        }
        if self.marks.get(root) == Some(&Mark::Black) {
            return Ok(());
        }

        let mut stack: Vec<(Vec<u8>, usize)> = vec![(root.to_vec(), 0)];
        while let Some((node, next_index)) = stack.last().cloned() {
            let parent_count = self.nodes.get(node.as_slice()).map_or(0, Vec::len);
            if next_index == parent_count {
                self.marks.insert(node.clone(), Mark::Black);
                self.postorder.push(node.clone());
                stack.pop();
                continue;
            }

            let parent = {
                let Some(parents) = self.nodes.get(node.as_slice()) else {
                    return Err(DagBaseError::new(
                        DagBaseErrorKind::Internal,
                        &node,
                        None,
                        None,
                    ));
                };
                let Some(parent) = parents.get(next_index) else {
                    return Err(DagBaseError::new(
                        DagBaseErrorKind::Internal,
                        &node,
                        None,
                        Some(next_index),
                    ));
                };
                parent.clone()
            };

            if let Some(frame) = stack.last_mut() {
                frame.1 = frame.1.saturating_add(1);
            }
            self.meter.examine(&node, Some(next_index))?;

            match self.marks.get(parent.as_slice()) {
                Some(Mark::Grey) => {
                    return Err(DagBaseError::new(
                        DagBaseErrorKind::Cycle,
                        &node,
                        Some(&parent),
                        Some(next_index),
                    ));
                }
                Some(Mark::Black) => {}
                None => {
                    self.load_node(&parent, Some(&node), Some(next_index))?;
                    stack.push((parent, 0));
                }
            }
        }
        Ok(())
    }
}

const FIRST_HEAD: u8 = 1;
const SECOND_HEAD: u8 = 2;
const BOTH_HEADS: u8 = FIRST_HEAD | SECOND_HEAD;
const STALE: u8 = 4;

fn add_flag(flags: &mut BTreeMap<Vec<u8>, u8>, node: &[u8], flag: u8) {
    let entry = flags.entry(node.to_vec()).or_insert(0);
    *entry |= flag;
}

fn canonical_roots(first_head: &[u8], second_head: &[u8]) -> Vec<Vec<u8>> {
    let mut roots = vec![first_head.to_vec(), second_head.to_vec()];
    roots.sort_by(|left, right| compare_entry_ids(left, right));
    roots.dedup();
    roots
}

/// Enumerates sorted unique maximal common ancestors of two DAG heads.
///
/// `lookup` must resolve only authenticated nodes from the single repository
/// DAG being replayed.  `first_head` and `second_head` are the actual prior
/// main head and the source in either order; the pair is canonicalized before
/// traversal so the answer does not depend on argument order.  The result is
/// sorted by [`compare_entry_ids`] and contains no duplicates.
///
/// Errors are total and fail closed.  In particular, missing reachable data is
/// [`DagBaseErrorKind::Incomplete`], a cycle is [`DagBaseErrorKind::Cycle`], a
/// noncanonical parent list is `UnsortedParents` or `DuplicateParent`, and
/// exhaustion is the relevant budget error.  No error path returns a partial
/// base list.
pub fn maximal_common_bases(
    lookup: &mut dyn DagLookup,
    first_head: &[u8],
    second_head: &[u8],
    limits: DagLimits,
) -> Result<Vec<Vec<u8>>, DagBaseError> {
    let roots = canonical_roots(first_head, second_head);
    let loaded = Loader::new(lookup, limits).load(&roots)?;
    let mut loaded = loaded;

    let mut flags: BTreeMap<Vec<u8>, u8> = BTreeMap::new();
    add_flag(&mut flags, first_head, FIRST_HEAD);
    add_flag(&mut flags, second_head, SECOND_HEAD);
    let mut maximal = Vec::new();

    for node in &loaded.children_first {
        let mut flag = flags.get(node).copied().unwrap_or(0);
        if flag & BOTH_HEADS == BOTH_HEADS {
            if flag & STALE == 0 {
                maximal.push(node.clone());
            }
            flag |= STALE;
        }
        if flag == 0 {
            continue;
        }
        let Some(parents) = loaded.nodes.get(node.as_slice()) else {
            return Err(DagBaseError::new(
                DagBaseErrorKind::Internal,
                node,
                None,
                None,
            ));
        };
        for (index, parent) in parents.iter().enumerate() {
            loaded.meter.examine(node, Some(index))?;
            add_flag(&mut flags, parent, flag);
        }
    }

    maximal.sort_by(|left, right| compare_entry_ids(left, right));
    Ok(maximal)
}

#[cfg(test)]
mod tests {
    // Feature: m4-server-core, Property AT-C16: deterministic DAG bases
    use super::*;
    use std::collections::BTreeSet;

    type TestDag = BTreeMap<Vec<u8>, Vec<Vec<u8>>>;

    fn id(fill: u8) -> Vec<u8> {
        vec![fill; 48]
    }

    fn dag(rows: &[(u8, &[u8])]) -> TestDag {
        rows.iter()
            .map(|(node, parents)| {
                (
                    id(*node),
                    parents.iter().map(|parent| id(*parent)).collect(),
                )
            })
            .collect()
    }

    fn bases(graph: &mut TestDag, first: u8, second: u8) -> Result<Vec<Vec<u8>>, DagBaseError> {
        let mut lookup = |node: &[u8]| graph.get(node).cloned();
        maximal_common_bases(
            &mut lookup,
            &id(first),
            &id(second),
            DagLimits::interface_default(),
        )
    }

    #[test]
    fn positive_linear_history_uses_the_nearer_unique_base() {
        let mut graph = dag(&[
            (0x10, &[]),
            (0x11, &[0x10]),
            (0x12, &[0x11]),
            (0x13, &[0x12]),
        ]);

        assert_eq!(bases(&mut graph, 0x13, 0x11).unwrap(), vec![id(0x11)]);
        assert_eq!(bases(&mut graph, 0x11, 0x13).unwrap(), vec![id(0x11)]);
        assert_eq!(bases(&mut graph, 0x13, 0x12).unwrap(), vec![id(0x12)]);
    }

    #[test]
    fn positive_diamond_enumerates_the_shared_base_once() {
        let mut graph = dag(&[
            (0x10, &[]),
            (0x20, &[0x10]),
            (0x30, &[0x10]),
            (0x40, &[0x20, 0x30]),
        ]);

        assert_eq!(bases(&mut graph, 0x20, 0x30).unwrap(), vec![id(0x10)]);
        assert_eq!(bases(&mut graph, 0x40, 0x30).unwrap(), vec![id(0x30)]);
    }

    #[test]
    fn positive_criss_cross_enumerates_both_maximal_bases() {
        // a2 and b2 are cross-merges of a1 and b1.  origin is also common,
        // but it is stale because it stands behind both maximal bases.
        let mut graph = dag(&[
            (0x10, &[]),
            (0x21, &[0x10]),
            (0x22, &[0x10]),
            (0x31, &[0x21, 0x22]),
            (0x32, &[0x21, 0x22]),
        ]);
        let want = vec![id(0x21), id(0x22)];

        assert_eq!(bases(&mut graph, 0x31, 0x32).unwrap(), want);
        assert_eq!(bases(&mut graph, 0x32, 0x31).unwrap(), want);
    }

    #[test]
    fn positive_same_head_is_its_own_maximal_common_ancestor() {
        let mut graph = dag(&[(0x10, &[]), (0x11, &[0x10])]);
        assert_eq!(bases(&mut graph, 0x11, 0x11).unwrap(), vec![id(0x11)]);
    }

    #[test]
    fn positive_complete_disconnected_dag_may_have_an_empty_base() {
        let mut graph = dag(&[(0x10, &[]), (0x20, &[])]);
        assert_eq!(
            bases(&mut graph, 0x10, 0x20).unwrap(),
            Vec::<Vec<u8>>::new()
        );
    }

    #[test]
    fn missing_parent_is_incomplete_never_an_empty_base_list() {
        let missing = id(0x44);
        let head = id(0x20);
        let mut graph = dag(&[(0x20, &[0x44])]);
        let error = bases(&mut graph, 0x20, 0x20).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::Incomplete);
        assert!(error.is_incomplete());
        assert_eq!(error.node(), missing.as_slice());
        assert_eq!(error.related(), Some(head.as_slice()));
        assert_eq!(error.parent_index(), Some(0));
    }

    #[test]
    fn missing_head_is_incomplete_without_parent_context() {
        let mut graph = dag(&[(0x10, &[])]);
        let error = bases(&mut graph, 0x10, 0x77).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::Incomplete);
        assert_eq!(error.node(), id(0x77).as_slice());
        assert_eq!(error.related(), None);
        assert_eq!(error.parent_index(), None);
    }

    #[test]
    fn self_parent_cycle_is_refused_at_the_closing_edge() {
        let mut graph = dag(&[(0x10, &[0x10])]);
        let error = bases(&mut graph, 0x10, 0x10).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::Cycle);
        assert_eq!(error.node(), id(0x10).as_slice());
        assert_eq!(error.related(), Some(id(0x10).as_slice()));
        assert_eq!(error.parent_index(), Some(0));
    }

    #[test]
    fn two_node_cycle_is_refused_instead_of_repeating_forever() {
        let mut graph = dag(&[(0x10, &[0x20]), (0x20, &[0x10])]);
        let error = bases(&mut graph, 0x10, 0x10).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::Cycle);
        assert_eq!(error.node(), id(0x20).as_slice());
        assert_eq!(error.related(), Some(id(0x10).as_slice()));
        assert_eq!(error.parent_index(), Some(0));
    }

    #[test]
    fn unsorted_parent_list_is_refused_at_the_decreasing_item() {
        let mut graph = dag(&[(0x10, &[]), (0x20, &[0x10]), (0x30, &[0x10])]);
        graph.insert(id(0x40), vec![id(0x30), id(0x20)]);
        let error = bases(&mut graph, 0x40, 0x10).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::UnsortedParents);
        assert_eq!(error.node(), id(0x40).as_slice());
        assert_eq!(error.related(), Some(id(0x20).as_slice()));
        assert_eq!(error.parent_index(), Some(1));
    }

    #[test]
    fn duplicate_parent_is_distinct_from_unsorted_input() {
        let mut graph = dag(&[(0x10, &[])]);
        graph.insert(id(0x20), vec![id(0x10), id(0x10)]);
        let error = bases(&mut graph, 0x20, 0x10).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::DuplicateParent);
        assert_eq!(error.parent_index(), Some(1));
    }

    #[test]
    fn node_budget_is_exhausted_before_loading_one_more_node() {
        let graph = dag(&[(0x10, &[]), (0x11, &[0x10])]);
        let limits = DagLimits::new(1, 100).unwrap();
        let head0 = id(0x11);
        let head1 = id(0x11);
        let mut lookup = |node: &[u8]| graph.get(node).cloned();
        let error = maximal_common_bases(&mut lookup, &head0, &head1, limits).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::NodeBudgetExceeded);
        assert!(error.is_budget_exceeded());
        assert_eq!(error.node(), id(0x10).as_slice());
        assert_eq!(error.related(), Some(id(0x11).as_slice()));
        assert_eq!(error.parent_index(), Some(0));
    }

    #[test]
    fn edge_budget_is_exhausted_at_the_exact_next_edge_examination() {
        let graph = dag(&[(0x10, &[]), (0x11, &[0x10])]);
        let limits = DagLimits::new(10, 1).unwrap();
        let head = id(0x11);
        let mut lookup = |node: &[u8]| graph.get(node).cloned();
        let error = maximal_common_bases(&mut lookup, &head, &head, limits).unwrap_err();

        assert_eq!(error.kind(), DagBaseErrorKind::EdgeBudgetExceeded);
        assert!(error.is_budget_exceeded());
        assert_eq!(error.node(), id(0x11).as_slice());
        assert_eq!(error.parent_index(), Some(0));
    }

    #[test]
    fn edge_budget_also_bounds_final_ancestry_propagation() {
        // One parent edge is examined in canonical validation, again in the
        // depth-first walk, and once more while propagating ancestry.  Two
        // units therefore fail only in the final pass; three complete exactly.
        let graph = dag(&[(0x10, &[]), (0x11, &[0x10])]);
        let head = id(0x11);

        let tight = DagLimits::new(10, 2).unwrap();
        let mut lookup = |node: &[u8]| graph.get(node).cloned();
        let error = maximal_common_bases(&mut lookup, &head, &head, tight).unwrap_err();
        assert_eq!(error.kind(), DagBaseErrorKind::EdgeBudgetExceeded);
        assert_eq!(error.node(), id(0x11).as_slice());
        assert_eq!(error.parent_index(), Some(0));

        let exact = DagLimits::new(10, 3).unwrap();
        let mut lookup = |node: &[u8]| graph.get(node).cloned();
        assert_eq!(
            maximal_common_bases(&mut lookup, &head, &head, exact).unwrap(),
            vec![id(0x11)]
        );
    }

    #[test]
    fn zero_limits_are_refused_before_any_graph_work() {
        assert!(DagLimits::new(0, 1).is_err());
        assert!(DagLimits::new(1, 0).is_err());
    }

    #[test]
    fn encoded_entry_id_order_is_length_then_bytes() {
        assert_eq!(compare_entry_ids(b"z", b"aa"), Ordering::Less);
        assert_eq!(compare_entry_ids(b"ab", b"aa"), Ordering::Greater);
        assert_eq!(compare_entry_ids(b"aa", b"aa"), Ordering::Equal);
    }

    fn small(node: u8) -> Vec<u8> {
        vec![node]
    }

    fn reference_ancestors(graph: &TestDag, start: &[u8]) -> BTreeSet<Vec<u8>> {
        let mut out = BTreeSet::new();
        let mut stack = vec![start.to_vec()];
        while let Some(node) = stack.pop() {
            if out.insert(node.clone()) {
                if let Some(parents) = graph.get(&node) {
                    for parent in parents {
                        stack.push(parent.clone());
                    }
                }
            }
        }
        out
    }

    fn reference_bases(graph: &TestDag, first: &[u8], second: &[u8]) -> Vec<Vec<u8>> {
        let first_ancestors = reference_ancestors(graph, first);
        let second_ancestors = reference_ancestors(graph, second);
        let common: BTreeSet<Vec<u8>> = first_ancestors
            .intersection(&second_ancestors)
            .cloned()
            .collect();
        let mut out = Vec::new();
        'candidate: for candidate in &common {
            for other in &common {
                if candidate != other && reference_ancestors(graph, other).contains(candidate) {
                    continue 'candidate;
                }
            }
            out.push(candidate.clone());
        }
        out.sort_by(|left, right| compare_entry_ids(left, right));
        out
    }

    #[test]
    fn exhaustive_height_five_acyclic_graphs_match_a_naive_oracle() {
        const NODE_COUNT: u8 = 5;
        let mut possible_edges = Vec::new();
        for child in 1..NODE_COUNT {
            for parent in 0..child {
                possible_edges.push((child, parent));
            }
        }

        for mask in 0..(1usize << possible_edges.len()) {
            let mut graph = TestDag::new();
            for node in 0..NODE_COUNT {
                graph.insert(small(node), Vec::new());
            }
            for (bit, (child, parent)) in possible_edges.iter().enumerate() {
                if mask & (1usize << bit) != 0 {
                    graph.get_mut(&small(*child)).unwrap().push(small(*parent));
                }
            }

            for first in 0..NODE_COUNT {
                for second in 0..NODE_COUNT {
                    let first_id = small(first);
                    let second_id = small(second);
                    let mut lookup = |node: &[u8]| graph.get(node).cloned();
                    let got = maximal_common_bases(
                        &mut lookup,
                        &first_id,
                        &second_id,
                        DagLimits::interface_default(),
                    )
                    .unwrap();
                    let want = reference_bases(&graph, &first_id, &second_id);
                    assert_eq!(
                        got, want,
                        "mask {mask:#x}, heads {first} and {second}, graph {graph:?}"
                    );
                }
            }
        }
    }
}
