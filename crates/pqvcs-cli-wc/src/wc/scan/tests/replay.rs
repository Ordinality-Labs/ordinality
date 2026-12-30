use std::collections::BTreeMap;

use pqvcs_cli_core::ops::record;
use pqvcs_cli_core::ops::test_support::Fixture;
use pqvcs_cli_core::wc::state::Entry;
use pqvcs_cli_core::wc::tree::{build_tree, flatten, EmptyDirs};
use pqvcs_kernel::chunk::read_file;
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind, MultiConflict, Tree, View};
use pqvcs_kernel::record::{op_type, LocalOperationRecord};
use pqvcs_kernel::store::ObjectStore;

use super::{blob, current_change, setup, snap, write};

fn store_change(
    f: &Fixture,
    id: ChangeId,
    parents: Vec<ObjectId>,
    entries: &[(&str, &str)],
    desc: &str,
) -> (ObjectId, ObjectId) {
    let mut flat = BTreeMap::new();
    for (path, body) in entries {
        flat.insert(
            path.as_bytes().to_vec(),
            Entry {
                kind: EntryKind::File,
                target: blob(f, body.as_bytes()),
            },
        );
    }
    let tree_id = build_tree(f.repo.store(), &flat).unwrap();
    let (_, cur) = current_change(f);
    let change = Change {
        id,
        parents,
        predecessors: vec![],
        tree: tree_id.clone(),
        description: desc.as_bytes().to_vec(),
        time: cur.time,
    };
    let rev_id = f.repo.store().put(&change.encode().unwrap()).unwrap();
    (rev_id, tree_id)
}

fn last_op_record(f: &Fixture) -> LocalOperationRecord {
    let pos = f.idx.ops().last().unwrap().position;
    f.idx.operation(pos).unwrap()
}

fn read_change_entries(f: &Fixture, rev_id: &ObjectId) -> BTreeMap<String, Entry> {
    let store = f.repo.store();
    let change = Change::decode(&store.get(rev_id).unwrap()).unwrap();
    let root = Tree::decode(&store.get(&change.tree).unwrap()).unwrap();
    let mut flat = BTreeMap::new();
    flatten(
        store,
        &root,
        &mut flat,
        Some(&mut Vec::new()),
        EmptyDirs::Omit,
    )
    .unwrap();
    flat.into_iter()
        .map(|(p, e)| (String::from_utf8(p).unwrap(), e))
        .collect()
}

#[test]
fn mid_stack_snapshot_replays_descendants_preserves_conflicts_and_remaps_branches() {
    let mut f = setup();

    let (base_id, _) = store_change(
        &f,
        ChangeId::random().unwrap(),
        vec![],
        &[("a.txt", "base-a\n"), ("b.txt", "base-b\n")],
        "base",
    );
    let mid_change_id = ChangeId::random().unwrap();
    let (mid_id, mid_tree) = store_change(
        &f,
        mid_change_id,
        vec![base_id.clone()],
        &[("a.txt", "mid-a\n"), ("b.txt", "base-b\n")],
        "mid",
    );
    let clean_child_change_id = ChangeId::random().unwrap();
    let (clean_child_id, _) = store_change(
        &f,
        clean_child_change_id,
        vec![mid_id.clone()],
        &[
            ("a.txt", "mid-a\n"),
            ("b.txt", "child-b\n"),
            ("c.txt", "only-in-child\n"),
        ],
        "clean child",
    );
    let conflict_tip_change_id = ChangeId::random().unwrap();
    let (conflict_tip_id, _) = store_change(
        &f,
        conflict_tip_change_id,
        vec![clean_child_id.clone()],
        &[
            ("a.txt", "tip-a-edit\n"),
            ("b.txt", "child-b\n"),
            ("c.txt", "only-in-child\n"),
        ],
        "conflict tip",
    );

    // Position `@` directly on `mid_id` with `main` pointing at `conflict_tip_id`.
    let view = View::new(
        mid_id.clone(),
        vec![(b"main".to_vec(), conflict_tip_id.clone())],
    )
    .unwrap();
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::SWITCH,
        &view,
        &[],
        None,
    )
    .unwrap();

    // Populate disk + WcState to match `mid_tree`.
    let empty_tree = f
        .repo
        .store()
        .put(&Tree::empty().encode().unwrap())
        .unwrap();
    crate::wc::checkout::checkout(&f.repo, &mut f.idx, &f.device, &empty_tree, &mid_tree).unwrap();

    // Edit `a.txt` on disk while `@` is mid-stack on `mid_id`.
    write(&f, "a.txt", b"mid-a-updated\n");
    let ops_before = f.idx.ops().len();

    let report = snap(&mut f);
    assert!(report.op.is_some(), "snapshot must detect the edit");

    // Must record a single SNAPSHOT op containing all 3 rewritten revisions.
    let ops_after = f.idx.ops().len();
    assert_eq!(ops_after, ops_before.saturating_add(1));
    let last_op = f.idx.ops().last().unwrap();
    assert_eq!(last_op.op_type, op_type::SNAPSHOT);
    let op_rec = last_op_record(&f);
    // outputs[0] is the new View ID, followed by the 3 created revisions (mid', clean_child', conflict_tip').
    assert_eq!(op_rec.outputs.len(), 4);

    let new_view =
        View::decode(&f.repo.store().get(f.idx.current_view().unwrap()).unwrap()).unwrap();
    let new_mid_id = new_view.working_copy.clone();
    assert_ne!(new_mid_id, mid_id);

    // `mid` preserved its Change_ID and recorded `mid_id` as predecessor.
    let new_mid = Change::decode(&f.repo.store().get(&new_mid_id).unwrap()).unwrap();
    assert_eq!(new_mid.id, mid_change_id);
    assert_eq!(new_mid.predecessors, vec![mid_id]);

    // Branch `main` was remapped to the replayed `conflict_tip_id`.
    let main_tip_id = new_view
        .branches()
        .iter()
        .find(|(name, _)| name == b"main")
        .map(|(_, target)| target.clone())
        .unwrap();
    assert_ne!(main_tip_id, conflict_tip_id);

    let new_tip = Change::decode(&f.repo.store().get(&main_tip_id).unwrap()).unwrap();
    assert_eq!(new_tip.id, conflict_tip_change_id);
    assert_eq!(new_tip.predecessors, vec![conflict_tip_id]);

    // Parent of `new_tip` is the replayed `clean_child`.
    let new_child_id = new_tip.parents.first().unwrap().clone();
    let new_child = Change::decode(&f.repo.store().get(&new_child_id).unwrap()).unwrap();
    assert_eq!(new_child.id, clean_child_change_id);
    assert_eq!(new_child.parents, vec![new_mid_id]);

    // Clean child got `a.txt = "mid-a-updated\n"` while keeping its own `b.txt` and `c.txt`.
    let child_entries = read_change_entries(&f, &new_child_id);
    let child_a = read_file(f.repo.store(), &child_entries.get("a.txt").unwrap().target).unwrap();
    let child_b = read_file(f.repo.store(), &child_entries.get("b.txt").unwrap().target).unwrap();
    assert_eq!(child_a, b"mid-a-updated\n");
    assert_eq!(child_b, b"child-b\n");
    assert!(child_entries.contains_key("c.txt"));

    // Conflict tip preserved a conflict on `a.txt` instead of failing.
    let tip_entries = read_change_entries(&f, &main_tip_id);
    let tip_a = tip_entries.get("a.txt").unwrap();
    assert_eq!(tip_a.kind, EntryKind::Conflict);
    let mc = MultiConflict::decode_any(&f.repo.store().get(&tip_a.target).unwrap()).unwrap();
    assert_eq!(mc.adds.len(), 2);
}

#[test]
fn leaf_working_copy_snapshot_takes_single_revision_fast_path() {
    let mut f = setup();
    write(&f, "leaf.txt", b"hello\n");
    let ops_before = f.idx.ops().len();
    let report = snap(&mut f);
    assert!(report.op.is_some());
    assert_eq!(f.idx.ops().len(), ops_before.saturating_add(1));
    let last_op = f.idx.ops().last().unwrap();
    assert_eq!(last_op.op_type, op_type::SNAPSHOT);
    let op_rec = last_op_record(&f);
    // outputs[0] is the new View ID, followed by the single new leaf working-copy revision.
    assert_eq!(op_rec.outputs.len(), 2);
}
