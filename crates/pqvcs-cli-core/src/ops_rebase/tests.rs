use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::hash::{HashAlgorithm, ObjectId};
use pqvcs_kernel::history::{ChangeId, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_kernel::KernelError;

use super::{rebase_pending_views, rebase_view_delta};
use crate::ops::test_support::{fixture, init, revision, view};
use crate::ops::{record, record_batch, OpIndex, PendingOp};
use crate::CliError;

fn id(byte: u8) -> ObjectId {
    ObjectId::of_encoded(HashAlgorithm::Sha384, &[byte])
}

fn make_view(
    wc: ObjectId,
    branches: &[(&[u8], ObjectId)],
    tags: &[(&[u8], ObjectId)],
    workspaces: &[(&[u8], ObjectId)],
) -> View {
    View::new_with_workspaces(
        wc,
        branches
            .iter()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect(),
        tags.iter().map(|(k, v)| (k.to_vec(), v.clone())).collect(),
        workspaces
            .iter()
            .map(|(k, v)| (k.to_vec(), v.clone()))
            .collect(),
    )
    .unwrap()
}

#[test]
fn record_batch_chains_snapshot_and_save_in_single_append() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let init_op_id = f.idx.ops()[0].op_id.clone();

    let snap_rev = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"");
    let snap_view = view(&snap_rev, None);
    let described_rev = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&init_rev),
        b"saved msg",
    );
    let next_rev = revision(
        &f.repo,
        ChangeId::random().unwrap(),
        Some(&described_rev),
        b"",
    );
    let save_view = view(&next_rev, Some(&described_rev));

    let batch = f.repo.store().batch();
    let snap_view_id = batch.put(&snap_view.encode().unwrap()).unwrap();
    batch.put(&save_view.encode().unwrap()).unwrap();
    batch.finish().unwrap();

    let save_created = [described_rev, next_rev];
    let ids = record_batch(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[
            PendingOp {
                op_type: op_type::SNAPSHOT,
                view: &snap_view,
                created: std::slice::from_ref(&snap_rev),
                second_input: None,
            },
            PendingOp {
                op_type: op_type::SAVE,
                view: &save_view,
                created: &save_created,
                second_input: None,
            },
        ],
    )
    .unwrap();
    assert_eq!(ids.len(), 2);
    assert_eq!(f.idx.ops().len(), 3);
    assert_eq!(f.idx.ops()[1].op_type, op_type::SNAPSHOT);
    assert_eq!(f.idx.ops()[2].op_type, op_type::SAVE);
    assert_eq!(f.idx.ops()[2].input_view.as_ref(), Some(&snap_view_id));

    let snap_record = f.idx.operation(1).unwrap();
    let save_record = f.idx.operation(2).unwrap();
    assert_eq!(snap_record.previous, init_op_id.digest());
    assert_eq!(save_record.previous, ids[0].digest());

    let before_len = f.idx.ops().len();
    let bad_rev = revision(&f.repo, ChangeId::random().unwrap(), None, b"");
    let bad_view = view(&bad_rev, None);
    let err = record_batch(
        &f.repo,
        &mut f.idx,
        &f.device,
        &[
            PendingOp {
                op_type: op_type::SNAPSHOT,
                view: &bad_view,
                created: std::slice::from_ref(&bad_rev),
                second_input: None,
            },
            PendingOp {
                op_type: op_type::SAVE,
                view: &bad_view,
                created: &[],
                second_input: None,
            },
        ],
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::Kernel(KernelError::InvalidParams(_))
    ));
    assert_eq!(f.idx.ops().len(), before_len);
}

#[test]
fn working_copy_three_way_merge_and_conflict() {
    let base = make_view(id(1), &[], &[], &[]);

    // Disjoint: only proposed changed working_copy.
    let prop = make_view(id(2), &[], &[], &[]);
    let latest = make_view(id(1), &[(b"feat", id(10))], &[], &[]);
    let merged = rebase_view_delta(&base, &prop, &latest, false).unwrap();
    assert_eq!(merged.working_copy, id(2));
    assert_eq!(merged.branch(b"feat"), Some(&id(10)));

    // Disjoint: only latest changed working_copy.
    let prop_branch = make_view(id(1), &[(b"other", id(11))], &[], &[]);
    let latest_wc = make_view(id(3), &[], &[], &[]);
    let merged = rebase_view_delta(&base, &prop_branch, &latest_wc, false).unwrap();
    assert_eq!(merged.working_copy, id(3));
    assert_eq!(merged.branch(b"other"), Some(&id(11)));

    // Convergent: both changed working_copy to the same revision.
    let same_wc = make_view(id(2), &[(b"feat", id(10))], &[], &[]);
    let merged = rebase_view_delta(&base, &prop, &same_wc, false).unwrap();
    assert_eq!(merged.working_copy, id(2));

    // Conflict: both changed working_copy to different revisions.
    let err = rebase_view_delta(&base, &prop, &latest_wc, false).unwrap_err();
    match &err {
        CliError::ConcurrentViewConflict { category, name, .. } => {
            assert_eq!(*category, "working copy");
            assert_eq!(name.as_slice(), b"default");
        }
        other => panic!("expected ConcurrentViewConflict, got {other:?}"),
    }
    assert!(err.to_string().contains("retry"), "{err}");
}

#[test]
fn scratch_snapshot_supersede_lets_successive_working_copies_compose() {
    let base = make_view(id(1), &[], &[], &[]);
    let prop = make_view(id(2), &[], &[], &[]);
    let latest = make_view(id(3), &[], &[], &[]);

    // Two different working-copy moves conflict under the strict rule.
    assert!(rebase_view_delta(&base, &prop, &latest, false).is_err());
    // Successive scratch snapshots of one working copy supersede each other.
    let merged = rebase_view_delta(&base, &prop, &latest, true).unwrap();
    assert_eq!(merged.working_copy, id(2));
}

#[test]
fn named_entries_conflict_matrix_for_branches_tags_and_workspaces() {
    #[derive(Clone, Copy)]
    enum Kind {
        Branch,
        Tag,
        Workspace,
    }

    let build = |kind: Kind, entries: &[(&[u8], ObjectId)]| match kind {
        Kind::Branch => make_view(id(1), entries, &[], &[]),
        Kind::Tag => make_view(id(1), &[], entries, &[]),
        Kind::Workspace => make_view(id(1), &[], &[], entries),
    };

    for (kind, expected_category) in [
        (Kind::Branch, "branch"),
        (Kind::Tag, "tag"),
        (Kind::Workspace, "workspace"),
    ] {
        let base = build(kind, &[(b"shared", id(10))]);

        // Disjoint add/update/delete succeeds.
        let prop_disjoint = build(kind, &[(b"shared", id(10)), (b"prop-only", id(20))]);
        let latest_disjoint = build(kind, &[(b"shared", id(10)), (b"latest-only", id(30))]);
        let merged = rebase_view_delta(&base, &prop_disjoint, &latest_disjoint, false).unwrap();
        let merged_entries = match kind {
            Kind::Branch => merged.branches(),
            Kind::Tag => merged.tags(),
            Kind::Workspace => merged.workspaces(),
        };
        assert_eq!(merged_entries.len(), 3);

        // Update-update conflict (different targets).
        let prop_upd = build(kind, &[(b"shared", id(11))]);
        let latest_upd = build(kind, &[(b"shared", id(12))]);
        let err = rebase_view_delta(&base, &prop_upd, &latest_upd, false).unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict { category, name, .. }
                    if *category == expected_category && name.as_slice() == b"shared"
            ),
            "expected update-update conflict for {expected_category}, got {err:?}"
        );

        // Convergent update-update (same target) succeeds.
        let merged_conv = rebase_view_delta(&base, &prop_upd, &prop_upd, false).unwrap();
        let conv_entries = match kind {
            Kind::Branch => merged_conv.branches(),
            Kind::Tag => merged_conv.tags(),
            Kind::Workspace => merged_conv.workspaces(),
        };
        assert_eq!(conv_entries, &[(b"shared".to_vec(), id(11))]);

        // Add-add conflict (different targets).
        let prop_add1 = build(kind, &[(b"shared", id(10)), (b"new-ref", id(21))]);
        let latest_add2 = build(kind, &[(b"shared", id(10)), (b"new-ref", id(22))]);
        let err = rebase_view_delta(&base, &prop_add1, &latest_add2, false).unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict { category, name, .. }
                    if *category == expected_category && name.as_slice() == b"new-ref"
            ),
            "expected add-add conflict for {expected_category}, got {err:?}"
        );

        // Add-add conflict (same target).
        let err = rebase_view_delta(&base, &prop_add1, &prop_add1, false).unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict { category, name, .. }
                    if *category == expected_category && name.as_slice() == b"new-ref"
            ),
            "expected same-target add-add conflict for {expected_category}, got {err:?}"
        );

        // Modify-delete conflict (proposed updated, latest deleted).
        let latest_del = build(kind, &[]);
        let err = rebase_view_delta(&base, &prop_upd, &latest_del, false).unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict { category, name, .. }
                    if *category == expected_category && name.as_slice() == b"shared"
            ),
            "expected modify-delete conflict for {expected_category}, got {err:?}"
        );

        // Delete-modify conflict (proposed deleted, latest updated).
        let prop_del = build(kind, &[]);
        let err = rebase_view_delta(&base, &prop_del, &latest_upd, false).unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict { category, name, .. }
                    if *category == expected_category && name.as_slice() == b"shared"
            ),
            "expected delete-modify conflict for {expected_category}, got {err:?}"
        );

        // Delete-delete is convergent.
        let merged_del = rebase_view_delta(&base, &prop_del, &latest_del, false).unwrap();
        let del_entries = match kind {
            Kind::Branch => merged_del.branches(),
            Kind::Tag => merged_del.tags(),
            Kind::Workspace => merged_del.workspaces(),
        };
        assert!(del_entries.is_empty());
    }
}

#[test]
fn hierarchical_prefix_conflicts_rejected_for_branches_and_tags() {
    let base = make_view(id(1), &[], &[], &[]);

    // Branch: latest adds `foo`, proposed adds `foo/bar`.
    let latest = make_view(id(1), &[(b"foo", id(10))], &[], &[]);
    let proposed = make_view(id(1), &[(b"foo/bar", id(11))], &[], &[]);
    let err = rebase_view_delta(&base, &proposed, &latest, false).unwrap_err();
    match &err {
        CliError::ConcurrentViewConflict {
            category,
            name,
            reason,
        } => {
            assert_eq!(*category, "branch");
            assert_eq!(name.as_slice(), b"foo/bar");
            assert!(reason.contains("foo"), "{reason}");
        }
        other => panic!("expected prefix conflict, got {other:?}"),
    }

    // Reverse direction: latest adds `foo/bar`, proposed adds `foo`.
    let err = rebase_view_delta(&base, &latest, &proposed, false).unwrap_err();
    assert!(matches!(
        &err,
        CliError::ConcurrentViewConflict {
            category: "branch",
            name,
            ..
        } if name.as_slice() == b"foo"
    ));

    // Non-colliding sibling prefix (`foo` vs `foobar`) succeeds.
    let sibling = make_view(id(1), &[(b"foobar", id(12))], &[], &[]);
    let merged = rebase_view_delta(&base, &sibling, &latest, false).unwrap();
    assert_eq!(merged.branch(b"foo"), Some(&id(10)));
    assert_eq!(merged.branch(b"foobar"), Some(&id(12)));

    // Tag prefix conflict (`v1` vs `v1/rc1`).
    let tag_latest = make_view(id(1), &[], &[(b"v1", id(10))], &[]);
    let tag_proposed = make_view(id(1), &[], &[(b"v1/rc1", id(11))], &[]);
    let err = rebase_view_delta(&base, &tag_proposed, &tag_latest, false).unwrap_err();
    assert!(matches!(
        &err,
        CliError::ConcurrentViewConflict {
            category: "tag",
            name,
            ..
        } if name.as_slice() == b"v1/rc1"
    ));

    // Replacing `foo` with `foo/bar` when `foo` was in base and latest didn't touch it succeeds.
    let base_with_foo = make_view(id(1), &[(b"foo", id(10))], &[], &[]);
    let latest_same = make_view(id(1), &[(b"foo", id(10)), (b"other", id(15))], &[], &[]);
    let prop_replace = make_view(id(1), &[(b"foo/bar", id(11))], &[], &[]);
    let merged = rebase_view_delta(&base_with_foo, &prop_replace, &latest_same, false).unwrap();
    assert_eq!(merged.branch(b"foo"), None);
    assert_eq!(merged.branch(b"foo/bar"), Some(&id(11)));
    assert_eq!(merged.branch(b"other"), Some(&id(15)));
}

#[test]
fn whole_view_operations_reject_concurrent_view_head_changes() {
    let f = fixture();
    let store = f.repo.store();
    let base = make_view(id(1), &[(b"main", id(2))], &[], &[]);
    let latest_changed = make_view(id(1), &[(b"main", id(2)), (b"other", id(3))], &[], &[]);
    let target_view = make_view(id(4), &[(b"main", id(2))], &[], &[]);

    let base_id = store.put(&base.encode().unwrap()).unwrap();
    let latest_id = store.put(&latest_changed.encode().unwrap()).unwrap();

    for (op_t, expected_name) in [
        (op_type::UNDO, b"undo".as_slice()),
        (op_type::OP_RESTORE, b"op restore".as_slice()),
        (op_type::GIT_IMPORT, b"git import".as_slice()),
    ] {
        let pending = [PendingOp {
            op_type: op_t,
            view: &target_view,
            created: &[],
            second_input: None,
        }];
        let err = rebase_pending_views(
            store,
            Some(&base_id),
            Some(&latest_id),
            &pending,
            |_| Ok(false),
            false,
        )
        .unwrap_err();
        assert!(
            matches!(
                &err,
                CliError::ConcurrentViewConflict {
                    category: "view",
                    name,
                    ..
                } if name.as_slice() == expected_name
            ),
            "expected whole-view conflict for op {op_t}, got {err:?}"
        );

        // When base view did not change (e.g. concurrent same-view op), it succeeds.
        let rebased = rebase_pending_views(
            store,
            Some(&base_id),
            Some(&base_id),
            &pending,
            |_| Ok(false),
            false,
        )
        .unwrap()
        .unwrap();
        assert_eq!(rebased, vec![target_view.clone()]);
    }
}

#[test]
fn conflict_error_escapes_untrusted_ref_names() {
    let base = make_view(id(1), &[], &[], &[]);
    let bad_name = b"feat\x1b[31m\nname";
    let latest = make_view(id(1), &[(bad_name.as_slice(), id(10))], &[], &[]);
    let proposed = make_view(id(1), &[(bad_name.as_slice(), id(11))], &[], &[]);
    let err = rebase_view_delta(&base, &proposed, &latest, false).unwrap_err();
    let rendered = err.to_string();
    assert!(!rendered.contains('\x1b'), "raw ESC leaked: {rendered:?}");
    assert!(!rendered.contains('\n'), "raw newline leaked: {rendered:?}");
    assert!(rendered.contains("branch"), "{rendered}");
    assert!(rendered.contains("retry"), "{rendered}");
}

#[test]
fn record_conflict_leaves_oplog_and_wc_rev_unmutated() {
    let mut f = fixture();
    let init_rev = init(&mut f);
    let rev_a = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"a");
    let rev_b = revision(&f.repo, ChangeId::random().unwrap(), Some(&init_rev), b"b");

    // Open a second OpIndex at the same base view (simulating a concurrent workspace).
    let (mut idx_b, _) = OpIndex::open(&f.repo).unwrap();

    // Workspace A creates branch `shared` -> rev_a.
    let view_a = make_view(init_rev.clone(), &[(b"shared", rev_a.clone())], &[], &[]);
    record(
        &f.repo,
        &mut f.idx,
        &f.device,
        op_type::BRANCH,
        &view_a,
        &[],
        None,
    )
    .unwrap();

    let oplog_bytes_before = std::fs::read(f.repo.dir().join("oplog")).unwrap();
    let wc_rev_before = std::fs::read(f.repo.dir().join("wc-rev")).unwrap();

    // Workspace B attempts to create branch `shared` -> rev_b from the stale base.
    let view_b = make_view(init_rev, &[(b"shared", rev_b)], &[], &[]);
    let err = record(
        &f.repo,
        &mut idx_b,
        &f.device,
        op_type::BRANCH,
        &view_b,
        &[],
        None,
    )
    .unwrap_err();
    assert!(matches!(
        err,
        CliError::ConcurrentViewConflict {
            category: "branch",
            ..
        }
    ));

    // Neither `.ord/oplog` nor `.ord/wc-rev` was mutated by the rejected record call.
    assert_eq!(
        std::fs::read(f.repo.dir().join("oplog")).unwrap(),
        oplog_bytes_before
    );
    assert_eq!(
        std::fs::read(f.repo.dir().join("wc-rev")).unwrap(),
        wc_rev_before
    );
}
