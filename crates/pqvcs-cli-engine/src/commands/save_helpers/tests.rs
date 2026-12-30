use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{Change, ChangeId, Tree, View};
use pqvcs_kernel::store::ObjectStore;

use super::{branch_to_move, stage_saved_revision_in_batch, SyncPointBranch};
use crate::head::{self, LocalHead};
use crate::ops::test_support::{fixture, init};

#[test]
fn branch_to_move_resolves_default_attached_and_detached_states() {
    let id = |tag: u8| ObjectId::of_encoded(HashAlgorithm::Sha384, &[tag]);
    let view = View::new(
        id(99),
        vec![(b"main".into(), id(1)), (b"topic".into(), id(2))],
    )
    .unwrap();
    let attached = |fallback_to_main| SyncPointBranch::Attached {
        name: b"topic".into(),
        fallback_to_main,
    };
    let cases = [
        (1, SyncPointBranch::DefaultMain, Some(&b"main"[..])),
        (2, SyncPointBranch::DefaultMain, None),
        (2, attached(false), Some(&b"topic"[..])),
        (1, attached(true), Some(&b"main"[..])),
        (1, attached(false), None),
        (1, SyncPointBranch::Detached, None),
    ];
    for (parent, state, expected) in cases {
        assert_eq!(
            branch_to_move(&view, Some(&id(parent)), &state),
            expected.map(Vec::from)
        );
    }
}

#[test]
fn stage_saved_revision_in_batch_stages_next_change_and_advances_branch() {
    let mut f = fixture();
    let root = init(&mut f);
    let store = f.repo.store();
    let tree = store.put(&Tree::empty().encode().unwrap()).unwrap();
    let saved = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![root.clone()],
        predecessors: Vec::new(),
        tree: tree.clone(),
        description: b"saved".into(),
        time: 42,
    };
    let rev = store.put(&saved.encode().unwrap()).unwrap();
    let base = View::new(
        root.clone(),
        vec![(b"main".into(), root.clone()), (b"topic".into(), root)],
    )
    .unwrap();
    let stage = |now| {
        f.repo
            .with_store_batch(|b| {
                stage_saved_revision_in_batch(&f.repo, &f.idx, b, &base, &rev, &saved, now)
            })
            .unwrap()
    };

    let (next, view) = stage(42);
    assert_eq!(view.branch(b"main"), Some(&rev));
    assert_eq!(view.default_working_copy(), &next);
    let next_change = Change::decode(&store.get(&next).unwrap()).unwrap();
    assert_eq!(
        (next_change.parents, next_change.tree, next_change.time),
        (vec![rev.clone()], tree, 42)
    );

    head::replace(&f.repo, &LocalHead::Attached(b"topic".into())).unwrap();
    let (_, topic) = stage(43);
    assert_eq!(
        (topic.branch(b"topic"), topic.branch(b"main")),
        (Some(&rev), base.branch(b"main"))
    );

    head::replace(&f.repo, &LocalHead::Detached).unwrap();
    assert_eq!(stage(44).1.branches(), base.branches());
}
