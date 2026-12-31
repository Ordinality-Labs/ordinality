use std::collections::BTreeSet;

use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::ChangeId;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::{
    current_flat, current_tree, file, root, setup, snap, transaction, tree_of, with, write, Change,
    Ctx, Marker, MarkerDirty, TreeCache, WcState,
};

#[test]
fn compute_upfront_plan_builds_identical_precomputed_plan_without_dirty_dir_probing() {
    const {
        assert!(
            transaction::TRACK_DIRTY_DIRS,
            "dirty-directory tracking must remain active under #[cfg(test)]"
        );
    }

    let mut f = setup();
    write(&f, "keep_dir/old.txt", b"old");
    write(&f, "gone/sub/removed.txt", b"bye");
    write(&f, "stay.txt", b"v1");
    assert!(snap(&mut f));

    let from = current_tree(&f);
    let mut map = current_flat(&f);
    map = with(map, "keep_dir/old.txt", None);
    map = with(map, "gone/sub/removed.txt", None);
    map = with(map, "stay.txt", Some(file(&f, b"v2")));
    map = with(map, "docs/nested/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);
    let old = WcState::load(&f.repo).unwrap();

    let (with_probing, _, _) = transaction::compute_upfront_plan_with_dirty_tracking(
        &f.repo,
        f.repo.store(),
        &from,
        &to,
        &old,
        None,
        true,
    )
    .unwrap();
    let (without_probing, _, _) = transaction::compute_upfront_plan_with_dirty_tracking(
        &f.repo,
        f.repo.store(),
        &from,
        &to,
        &old,
        None,
        false,
    )
    .unwrap();

    assert!(
        !with_probing.planned_dirs.is_empty(),
        "probing enabled must collect planned dirty directories"
    );
    assert!(with_probing.planned_dirs.contains(b"".as_slice()));
    assert!(with_probing.planned_dirs.contains(b"keep_dir".as_slice()));
    assert!(with_probing.planned_dirs.contains(b"docs".as_slice()));
    assert!(with_probing
        .planned_dirs
        .contains(b"docs/nested".as_slice()));
    assert!(
        without_probing.planned_dirs.is_empty(),
        "probing disabled must leave planned_dirs empty"
    );

    assert_eq!(
        with_probing.precomputed.from_empty,
        without_probing.precomputed.from_empty
    );
    assert_eq!(
        with_probing.precomputed.prior_unmat,
        without_probing.precomputed.prior_unmat
    );
    assert_eq!(
        with_probing.precomputed.removals,
        without_probing.precomputed.removals
    );
    assert_eq!(
        with_probing.precomputed.writes,
        without_probing.precomputed.writes
    );
    assert_eq!(
        with_probing.precomputed.plan.wanted,
        without_probing.precomputed.plan.wanted
    );
    assert_eq!(
        with_probing.precomputed.plan.unmat,
        without_probing.precomputed.plan.unmat
    );
    assert_eq!(
        with_probing.precomputed.plan.to_saw_submodule,
        without_probing.precomputed.plan.to_saw_submodule
    );
    assert_eq!(
        with_probing.precomputed.plan.to_saw_empty_dir,
        without_probing.precomputed.plan.to_saw_empty_dir
    );
    assert_eq!(
        with_probing
            .precomputed
            .plan
            .diff
            .keys()
            .collect::<Vec<_>>(),
        without_probing
            .precomputed
            .plan
            .diff
            .keys()
            .collect::<Vec<_>>()
    );
}

#[test]
fn finalize_coalesced_and_note_resume_dirty_dirs_record_dir_flush_log_in_tests() {
    let mut f = setup();
    write(&f, "keep_dir/old.txt", b"old");
    assert!(snap(&mut f));
    write(&f, "keep_dir/.keep", b"keep");

    // 1. `note_resume_dirty_dirs` still populates `dirty_dirs` and flushes
    //    into `dir_flush_log` under `#[cfg(test)]`.
    let from = current_tree(&f);
    let parent = f.idx.ops()[0].output_view.clone();
    let cache = TreeCache::new(f.repo.store());
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::load(&f.repo).unwrap(),
        parent,
        &from,
        &from,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.marker = Some(Marker {
        from: from.clone(),
        to: from.clone(),
        nonce: None,
        dirty: MarkerDirty::Planned(BTreeSet::from([
            b"".to_vec(),
            b"keep_dir".to_vec(),
            b"nonexistent_dir".to_vec(),
        ])),
    });
    transaction::note_resume_dirty_dirs(&mut ctx, &[], &[], &[]).unwrap();
    pqvcs_cli_core::repo::dir_flush_log::take();
    ctx.flush_dirty_dirs().unwrap();
    drop(ctx);
    let resume_flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    assert!(
        resume_flushed.contains(&root(&f)),
        "note_resume_dirty_dirs must record root flush in tests: {resume_flushed:?}"
    );
    assert!(
        resume_flushed.contains(&root(&f).join("keep_dir")),
        "note_resume_dirty_dirs must record surviving planned dir in tests: {resume_flushed:?}"
    );
    assert!(
        !resume_flushed.contains(&root(&f).join("nonexistent_dir")),
        "note_resume_dirty_dirs must skip missing dir: {resume_flushed:?}"
    );

    // 2. `finalize_coalesced` (via `execute_transaction`) still records dirty
    //    working-copy directories in `dir_flush_log` under `#[cfg(test)]`.
    let mut map = current_flat(&f);
    map = with(map, "keep_dir/old.txt", None);
    map = with(map, "docs/nested/new.txt", Some(file(&f, b"new")));
    let to = tree_of(&f, &map);

    let view_id = f.idx.current_view().unwrap().clone();
    let view = pqvcs_cli_core::helpers::load_view(f.repo.store(), &view_id).unwrap();
    let prev_wc = f.repo.workspace_working_copy(&view).unwrap().clone();
    let new_change = Change {
        id: ChangeId::random().unwrap(),
        parents: vec![prev_wc],
        predecessors: Vec::new(),
        tree: to.clone(),
        description: Vec::new(),
        time: SystemClock.now(),
    };
    let batch = f.repo.store().batch();
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();
    let created = [rev_id];
    let pending = [PendingOp {
        op_type: op_type::RESTORE,
        view: &next_view,
        created: &created,
        second_input: None,
    }];

    pqvcs_cli_core::repo::dir_flush_log::take();
    transaction::execute_transaction(
        &f.repo,
        &mut f.idx,
        &f.device,
        transaction::CheckoutTx {
            from: &from,
            to: &to,
            ops: &pending,
            batch: Some(batch),
            wc_state: None,
            cached_trees: None,
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();
    let coalesced_flushed = pqvcs_cli_core::repo::dir_flush_log::take();
    for expected in [
        root(&f),
        root(&f).join("keep_dir"),
        root(&f).join("docs"),
        root(&f).join("docs/nested"),
    ] {
        assert!(
            coalesced_flushed.contains(&expected),
            "finalize_coalesced must record {expected:?} in dir_flush_log in tests: {coalesced_flushed:?}"
        );
    }
}
