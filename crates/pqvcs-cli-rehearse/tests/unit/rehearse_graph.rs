use pqvcs_cli_rehearse::rehearse::graph::build;
use pqvcs_cli_rehearse::rehearse::pairs_types::{CandidateRow, PairClass, PairRow};
use pqvcs_cli_rehearse::rehearse::pairs_types::{CandidateState, ConflictInfo};
use pqvcs_cli_rehearse::rehearse::plan_types::{GraphEdgeKind, GroupClass, GroupReport};
use pqvcs_cli_rehearse::rehearse::plan_types::{GroupBudget, GroupRow, OrderOutcome};
use pqvcs_cli_rehearse::rehearse::types::Source;
use pqvcs_cli_rehearse::rehearse::types::State;

fn cand(name: &str, availability: State, state: CandidateState) -> CandidateRow {
    CandidateRow {
        source: Source::GitRef,
        name: name.to_owned(),
        head: Some("a".repeat(40)),
        availability,
        state,
        reason: None,
        conflicts: Vec::new(),
    }
}

fn empty_groups() -> GroupReport {
    GroupReport {
        budget: GroupBudget {
            group_size: 3,
            orders_limit: None,
            max_groups: 512,
        },
        simulated: Vec::new(),
        skipped_groups: Vec::new(),
    }
}

#[test]
fn edges_include_only_real_conflicts_and_never_clean_overlaps() {
    let candidates = vec![
        cand("refs/heads/a", State::Available, CandidateState::Rehearsed),
        cand("refs/heads/b", State::Available, CandidateState::Rehearsed),
        cand("refs/heads/c", State::Available, CandidateState::Rehearsed),
        cand(
            "refs/heads/missing",
            State::MissingObjects,
            CandidateState::Unavailable,
        ),
    ];
    let pairs = vec![
        PairRow {
            a: 0,
            b: 1,
            class: PairClass::CleanOverlap,
            shared_paths: vec!["shared.rs".to_owned()],
            conflicts: Vec::new(),
            error: None,
        },
        PairRow {
            a: 0,
            b: 2,
            class: PairClass::Conflict,
            shared_paths: vec!["real.rs".to_owned()],
            conflicts: vec![ConflictInfo {
                path: "real.rs".to_owned(),
                kind: "content",
            }],
            error: None,
        },
        PairRow {
            a: 1,
            b: 2,
            class: PairClass::CleanDisjoint,
            shared_paths: Vec::new(),
            conflicts: Vec::new(),
            error: None,
        },
    ];

    let graph = build(&candidates, &pairs, &empty_groups());
    // Only the 3 available candidates are nodes.
    assert_eq!(graph.nodes.len(), 3);
    assert_eq!(graph.edges.len(), 1);
    assert_eq!(graph.edges[0].a, 0);
    assert_eq!(graph.edges[0].b, 2);
    assert_eq!(graph.edges[0].evidence[0].kind, GraphEdgeKind::PairConflict);
    assert_eq!(graph.edges[0].evidence[0].paths, vec!["real.rs"]);
}

#[test]
fn group_conflicts_and_order_effects_add_edges_with_evidence() {
    let candidates = vec![
        cand("refs/heads/a", State::Available, CandidateState::Rehearsed),
        cand("refs/heads/b", State::Available, CandidateState::Rehearsed),
        cand("refs/heads/c", State::Available, CandidateState::Rehearsed),
    ];
    let groups = GroupReport {
        budget: GroupBudget {
            group_size: 3,
            orders_limit: None,
            max_groups: 512,
        },
        simulated: vec![GroupRow {
            key: "a+b+c".to_owned(),
            members: vec![0, 1, 2],
            class: GroupClass::DivergentTrees,
            orders: vec![
                OrderOutcome {
                    order: vec![1, 2, 0],
                    order_keys: vec!["b".to_owned(), "c".to_owned(), "a".to_owned()],
                    outcome: "clean",
                    tree: Some("sha384:1111".to_owned()),
                    conflicts: Vec::new(),
                    error: None,
                },
                OrderOutcome {
                    order: vec![0, 1, 2],
                    order_keys: vec!["a".to_owned(), "b".to_owned(), "c".to_owned()],
                    outcome: "clean",
                    tree: Some("sha384:2222".to_owned()),
                    conflicts: Vec::new(),
                    error: None,
                },
            ],
            distinct_trees: vec!["sha384:1111".to_owned(), "sha384:2222".to_owned()],
            conflicts: Vec::new(),
        }],
        skipped_groups: Vec::new(),
    };

    let graph = build(&candidates, &[], &groups);
    assert_eq!(graph.edges.len(), 3);
    for edge in &graph.edges {
        assert_eq!(edge.evidence[0].kind, GraphEdgeKind::OrderEffect);
        assert_eq!(edge.evidence[0].group.as_deref(), Some("a+b+c"));
        assert_eq!(edge.evidence[0].orders.len(), 2);
    }
}
