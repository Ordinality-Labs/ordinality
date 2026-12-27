use pqvcs_cli_rehearse::rehearse::groups::{deterministic_orders, enumerate_groups};
use pqvcs_cli_rehearse::rehearse::pairs_types::{PairClass, PairRow};
use std::collections::BTreeSet;

#[test]
fn default_orders_puts_each_candidate_last_once() {
    let orders = deterministic_orders(&[0, 1, 2], None);
    assert_eq!(orders, vec![vec![1, 2, 0], vec![0, 2, 1], vec![0, 1, 2]]);
}

#[test]
fn explicit_orders_extends_with_distinct_permutations() {
    let orders = deterministic_orders(&[0, 1, 2], Some(6));
    assert_eq!(orders.len(), 6);
    let unique: BTreeSet<_> = orders.iter().collect();
    assert_eq!(unique.len(), 6);
}

#[test]
fn enumerate_groups_requires_clean_clique_and_overlap_connectivity() {
    let pairs = vec![
        PairRow {
            a: 0,
            b: 1,
            class: PairClass::CleanOverlap,
            shared_paths: vec!["a.txt".to_owned()],
            conflicts: Vec::new(),
            error: None,
        },
        PairRow {
            a: 1,
            b: 2,
            class: PairClass::CleanOverlap,
            shared_paths: vec!["b.txt".to_owned()],
            conflicts: Vec::new(),
            error: None,
        },
        PairRow {
            a: 0,
            b: 2,
            class: PairClass::CleanDisjoint,
            shared_paths: Vec::new(),
            conflicts: Vec::new(),
            error: None,
        },
        // Candidate 3 conflicts with 0 -> cannot join group with 0.
        PairRow {
            a: 0,
            b: 3,
            class: PairClass::Conflict,
            shared_paths: vec!["a.txt".to_owned()],
            conflicts: Vec::new(),
            error: None,
        },
    ];
    let groups = enumerate_groups(&pairs, 3, 100);
    assert_eq!(groups, vec![vec![0, 1, 2]]);
}
