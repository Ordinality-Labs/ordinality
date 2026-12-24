use std::cmp::Ordering;
use std::collections::BTreeMap;

// Feature: m4-server-core, Property AT-C16: deterministic DAG bases
use pqvcs_server_ops::dag_bases::{
    compare_entry_ids, maximal_common_bases, DagBaseError, DagBaseErrorKind, DagLimits,
};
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
