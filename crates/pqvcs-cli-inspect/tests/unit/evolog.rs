#![allow(unused_imports)]
use pqvcs_cli_inspect::commands::evolog::topo_sort_predecessors;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{ChangeId, Tree};

use clap::Args;
use pqvcs_cli_core::display::escape;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::ops::test_support::{fixture, init};
use pqvcs_cli_core::ops::OpIndex;
use pqvcs_cli_core::repo::LockMode;
use pqvcs_cli_engine::revset;
use pqvcs_cli_engine::wc::tree::TreeCache;
use pqvcs_cli_runtime::json;
use pqvcs_cli_runtime::term::{
    format_timestamp, shortest_unique_prefixes, Style, MIN_UNIQUE_PREFIX,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use std::cmp::Ordering;
use std::collections::{BinaryHeap, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;

#[test]
fn topo_sort_handles_predecessor_cycle_deterministically() {
    let mut f = fixture();
    let _ = init(&mut f);
    let tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    let cid = ChangeId::random().unwrap();

    let id_a = ObjectId::of_encoded(f.repo.config().hash, b"cycle-a");
    let id_b = ObjectId::of_encoded(f.repo.config().hash, b"cycle-b");

    let mut changes = HashMap::new();
    changes.insert(
        id_a.clone(),
        Change {
            id: cid,
            parents: vec![],
            predecessors: vec![id_b.clone()],
            tree: tree.clone(),
            description: b"a".to_vec(),
            time: 200,
        },
    );
    changes.insert(
        id_b.clone(),
        Change {
            id: cid,
            parents: vec![],
            predecessors: vec![id_a.clone()],
            tree,
            description: b"b".to_vec(),
            time: 100,
        },
    );

    let ordered = topo_sort_predecessors(&id_a, &changes, &f.idx);
    assert_eq!(ordered, vec![id_a, id_b]);
}
