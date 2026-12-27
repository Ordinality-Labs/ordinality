use std::collections::HashMap;
use std::sync::Mutex;

use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::{MemoryStore, ObjectStore};
use pqvcs_kernel::KernelError;

use super::{discover_ordered_stack_branches_from_store, reachable_children_from_view};

struct CountingStore {
    inner: MemoryStore,
    reads: Mutex<HashMap<ObjectId, usize>>,
}

impl CountingStore {
    fn new() -> Self {
        Self {
            inner: MemoryStore::new(HashAlgorithm::Sha384),
            reads: Mutex::new(HashMap::new()),
        }
    }

    fn reset_counts(&self) {
        self.reads.lock().expect("lock").clear();
    }

    fn total_reads(&self) -> usize {
        self.reads.lock().expect("lock").values().sum()
    }

    fn max_reads_per_object(&self) -> usize {
        self.reads
            .lock()
            .expect("lock")
            .values()
            .copied()
            .max()
            .unwrap_or(0)
    }
}

impl ObjectStore for CountingStore {
    fn put(&self, encoded: &[u8]) -> Result<ObjectId, KernelError> {
        self.inner.put(encoded)
    }

    fn get(&self, id: &ObjectId) -> Result<Vec<u8>, KernelError> {
        let mut reads = self.reads.lock().expect("lock");
        let entry = reads.entry(id.clone()).or_insert(0);
        *entry = entry.saturating_add(1);
        drop(reads);
        self.inner.get(id)
    }

    fn contains(&self, id: &ObjectId) -> Result<bool, KernelError> {
        self.inner.contains(id)
    }
}

fn empty_tree(store: &CountingStore) -> ObjectId {
    let tree = Tree::new(Vec::new()).expect("empty tree");
    store
        .put(&tree.encode().expect("encode tree"))
        .expect("put tree")
}

fn commit(
    store: &CountingStore,
    tree: &ObjectId,
    parents: Vec<ObjectId>,
    desc: &str,
    time: u64,
) -> ObjectId {
    let change = Change {
        id: ChangeId::random().expect("change id"),
        parents,
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: desc.as_bytes().to_vec(),
        time,
    };
    store
        .put(&change.encode().expect("encode change"))
        .expect("put change")
}

#[test]
fn reachable_children_from_view_decodes_each_reachable_change_once() {
    let store = CountingStore::new();
    let tree = empty_tree(&store);

    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=120u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }
    let s1 = commit(&store, &tree, vec![trunk.clone()], "s1", 200);
    let s2 = commit(&store, &tree, vec![s1.clone()], "s2", 201);
    let wc = commit(&store, &tree, vec![s2.clone()], "wc", 202);

    let view = View::new(
        wc,
        vec![
            (b"main".to_vec(), trunk),
            (b"feat/1".to_vec(), s1.clone()),
            (b"feat/2".to_vec(), s2.clone()),
        ],
    )
    .expect("view");

    store.reset_counts();
    let mut cache = HashMap::new();
    let children = reachable_children_from_view(&store, &view, &mut cache).expect("children");
    assert_eq!(children.get(&s1), Some(&vec![s2]));
    assert_eq!(
        store.total_reads(),
        123,
        "reachable_children_from_view must decode each reachable Change once"
    );
    assert_eq!(store.max_reads_per_object(), 1);
}

#[test]
fn discover_ordered_stack_branches_handles_linear_diamond_and_unrelated_branches() {
    let store = CountingStore::new();
    let tree = empty_tree(&store);

    let mut trunk = commit(&store, &tree, Vec::new(), "root", 1);
    for i in 2..=150u64 {
        trunk = commit(&store, &tree, vec![trunk], &format!("trunk-{i}"), i);
    }

    let mut branches = vec![(b"main".to_vec(), trunk.clone())];
    for b in 0..10u64 {
        let mut tip = trunk.clone();
        for step in 0..2u64 {
            tip = commit(
                &store,
                &tree,
                vec![tip],
                &format!("other-{b}-{step}"),
                1000u64
                    .saturating_add(b.saturating_mul(10))
                    .saturating_add(step),
            );
        }
        branches.push((format!("other/{b}").into_bytes(), tip));
    }

    // Diamond stack: trunk -> base -> {z-left, a-right} -> top.
    let base = commit(&store, &tree, vec![trunk.clone()], "base", 500);
    let z_left = commit(&store, &tree, vec![base.clone()], "z-left", 501);
    let a_right = commit(&store, &tree, vec![base.clone()], "a-right", 502);
    let top = commit(
        &store,
        &tree,
        vec![z_left.clone(), a_right.clone()],
        "top",
        503,
    );
    let wc = commit(&store, &tree, vec![top.clone()], "wc", 504);

    branches.push((b"stack/base".to_vec(), base));
    branches.push((b"stack/z-left".to_vec(), z_left));
    branches.push((b"stack/a-right".to_vec(), a_right));
    branches.push((b"stack/top".to_vec(), top));

    let view = View::new(wc.clone(), branches).expect("view");
    store.reset_counts();

    let ordered = discover_ordered_stack_branches_from_store(
        &store,
        &view,
        &wc,
        &[trunk],
        Some("main"),
        false,
    )
    .expect("discover ordered");
    let names: Vec<&str> = ordered.iter().map(|(n, _)| n.as_str()).collect();
    assert_eq!(
        names,
        vec!["stack/base", "stack/a-right", "stack/z-left", "stack/top"],
        "diamond stack must order bottom-up with alphabetical tie-breaking"
    );
    // 150 trunk + 20 other + 4 stack + 1 wc = 175 reachable Changes, each read once.
    assert_eq!(store.total_reads(), 175);
    assert_eq!(store.max_reads_per_object(), 1);
}
