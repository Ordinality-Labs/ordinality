use std::cell::RefCell;
use std::collections::{BTreeSet, HashMap};
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};
use std::rc::Rc;

use pqvcs_cli_core::head::{self, HeadTransition, LocalHead};
use pqvcs_cli_core::keys::SignerProvider;
use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::finalize::collect_surviving_dirty_dirs;
use super::prestage::{create_prestaged_temp, pre_stage_writes_linux, PrestageSource};
use super::{
    compute_upfront_plan, execute_transaction, repo_and_wc_same_dev, CheckoutTx, PreStagedWrites,
    PrecomputedPlan, UpfrontPlan,
};
use crate::wc::checkout::fault::{self, Point};
use crate::wc::checkout::marker_path;
use crate::wc::checkout::plan::Plan;
use crate::wc::checkout::staging::PreparedWrite;
use crate::wc::checkout::sync::syncfs_hook as wc_syncfs_hook;
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::checkout::{
    read_marker, run_with_coalesced, write_marker, Marker, MarkerDirty, Mode, Staged,
};
use crate::wc::state::{Entry, WcState};
use crate::wc::test_support::{current_tree, file, read, root, setup, snap_changed as snap, write};

fn upfront_with_writes(
    writes: Vec<(Vec<u8>, Entry)>,
    verified_dir_devs: HashMap<Vec<u8>, u64>,
) -> UpfrontPlan {
    UpfrontPlan {
        planned_dirs: BTreeSet::new(),
        precomputed: PrecomputedPlan {
            plan: Plan::default(),
            prior_unmat: BTreeSet::new(),
            from_empty: false,
            removals: Vec::new(),
            writes,
        },
        verified_dir_devs,
    }
}

#[test]
fn create_prestaged_temp_sets_expected_permissions_for_regular_and_executable_files() {
    let f = setup();
    let parent_dir = File::open(root(&f)).unwrap();
    let abs = root(&f).join("target.sh");
    let mut seq = 1u64;

    let regular = create_prestaged_temp(
        parent_dir.as_fd(),
        &abs,
        PrestageSource::Bytes(b"plain-data\n"),
        false,
        "testnonce",
        &mut seq,
    )
    .unwrap();
    assert_eq!(fs::read(&regular).unwrap(), b"plain-data\n");
    let regular_mode = fs::metadata(&regular).unwrap().permissions().mode();
    assert_eq!(
        regular_mode & 0o111,
        0,
        "non-executable prestaged temp must not have execute bits set: {regular_mode:#o}"
    );

    let executable = create_prestaged_temp(
        parent_dir.as_fd(),
        &abs,
        PrestageSource::Bytes(b"#!/bin/sh\n"),
        true,
        "testnonce",
        &mut seq,
    )
    .unwrap();
    assert_eq!(fs::read(&executable).unwrap(), b"#!/bin/sh\n");
    let exec_mode = fs::metadata(&executable).unwrap().permissions().mode();
    assert_ne!(
        exec_mode & 0o100,
        0,
        "executable prestaged temp must have owner execute bit set: {exec_mode:#o}"
    );
    assert_eq!(
        exec_mode & 0o111,
        (exec_mode & 0o444) >> 2,
        "executable prestaged temp must mirror read bits onto execute bits: {exec_mode:#o}"
    );
}

fn prepare_file_change_tx(
    f: &pqvcs_cli_core::ops::test_support::Fixture,
    batch: &pqvcs_kernel_store::FsStoreBatch<'_>,
    rel_path: &str,
    new_bytes: &[u8],
) -> (
    pqvcs_kernel::hash::ObjectId,
    pqvcs_kernel::hash::ObjectId,
    pqvcs_kernel::hash::ObjectId,
    pqvcs_kernel::history::View,
) {
    let from = current_tree(f);
    let mut map = current_flat(f);
    map = with(map, rel_path, Some(file(f, new_bytes)));
    let to = tree_of(f, &map);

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
    let rev_id = batch.put(&new_change.encode().unwrap()).unwrap();
    let next_view = view
        .with_workspace_revision(f.repo.workspace_name().as_bytes(), rev_id.clone())
        .unwrap();
    batch.put(&next_view.encode().unwrap()).unwrap();
    (from, to, rev_id, next_view)
}

#[test]
fn finalize_coalesced_runs_syncfs_before_head_commit_and_marker_removal() {
    // 1. Success path: at the moment Barrier 3 syncfs_dir runs, `.ord/head`
    //    must still hold the prior head and `.ord/checkout-pending` must still
    //    exist; afterward `.ord/head` is committed, the marker is removed, and
    //    `.ord` metadata directory is flushed.
    {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"target-branch".to_vec());
        assert_ne!(old_head, Some(next_head.clone()));

        let head_path = f.repo.workspace_dir().join("head");
        let old_head_bytes = fs::read(&head_path).ok();
        let marker = marker_path(&f.repo);
        let observed = Rc::new(RefCell::new(Vec::<(Option<Vec<u8>>, bool)>::new()));
        let observed_hook = Rc::clone(&observed);

        wc_syncfs_hook::reset();
        pqvcs_cli_core::repo::dir_flush_log::take();
        wc_syncfs_hook::set_on_call(move |_| {
            let head_now = fs::read(&head_path).ok();
            let marker_present = marker.exists();
            observed_hook.borrow_mut().push((head_now, marker_present));
        });

        execute_transaction(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &from,
                to: &to,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: old_head.clone(),
                    next: next_head.clone(),
                }),
                skip_checkout: false,
            },
        )
        .unwrap();

        assert_eq!(wc_syncfs_hook::take_count(), 1);
        let snapshots = observed.borrow();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(
            snapshots[0].0, old_head_bytes,
            ".ord/head must not be committed before syncfs_dir"
        );
        assert!(
            snapshots[0].1,
            ".ord/checkout-pending must still exist when syncfs_dir runs"
        );
        assert_eq!(head::read(&f.repo).unwrap(), Some(next_head));
        assert!(!marker_path(&f.repo).exists());
        assert_eq!(read(&f, "sub/a.txt").unwrap(), b"v2");

        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let sub_pos = flushed
            .iter()
            .position(|p| p == &root(&f).join("sub"))
            .expect("surviving dirty dir should be recorded");
        let ws_pos = flushed
            .iter()
            .rposition(|p| p == f.repo.workspace_dir())
            .expect("workspace metadata dir should be flushed after head/marker commit");
        assert!(
            sub_pos < ws_pos,
            "surviving dir must be flushed before workspace metadata dir: {flushed:?}"
        );
    }

    // 2. Hard failure on Barrier 3 syncfs_dir: `.ord/head` must NOT be
    //    committed and `.ord/checkout-pending` must remain on disk for recovery.
    {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"target-branch".to_vec());

        wc_syncfs_hook::reset();
        wc_syncfs_hook::fail_on_call(0);

        let err = execute_transaction(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &from,
                to: &to,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: old_head.clone(),
                    next: next_head,
                }),
                skip_checkout: false,
            },
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                pqvcs_cli_core::error::CliError::RecordedThenFailed { .. }
            ),
            "expected RecordedThenFailed on Barrier 3 syncfs failure, got {err:?}"
        );
        assert_eq!(wc_syncfs_hook::take_count(), 1);
        assert_eq!(
            head::read(&f.repo).unwrap(),
            old_head,
            ".ord/head must remain unchanged when syncfs_dir fails"
        );
        assert!(
            marker_path(&f.repo).exists(),
            ".ord/checkout-pending must remain on disk when syncfs_dir fails"
        );
    }
}

#[test]
fn finalize_coalesced_enosys_and_eperm_fallback_flushes_dirs_before_head_and_marker() {
    for errno in [
        rustix::io::Errno::NOSYS.raw_os_error(),
        rustix::io::Errno::PERM.raw_os_error(),
    ] {
        let mut f = setup();
        write(&f, "sub/a.txt", b"v1");
        assert!(snap(&mut f));
        let batch = f.repo.store().batch();
        let (from, to, rev_id, next_view) = prepare_file_change_tx(&f, &batch, "sub/a.txt", b"v2");
        let old_head = head::read(&f.repo).unwrap();
        let next_head = LocalHead::Attached(b"fallback-branch".to_vec());

        let head_path = f.repo.workspace_dir().join("head");
        let old_head_bytes = fs::read(&head_path).ok();
        let marker = marker_path(&f.repo);
        let observed = Rc::new(RefCell::new(Vec::<(Option<Vec<u8>>, bool)>::new()));
        let observed_hook = Rc::clone(&observed);

        wc_syncfs_hook::reset();
        wc_syncfs_hook::fail_on_call_errno(0, errno);
        wc_syncfs_hook::set_on_call(move |_| {
            let head_now = fs::read(&head_path).ok();
            let marker_present = marker.exists();
            observed_hook.borrow_mut().push((head_now, marker_present));
        });
        pqvcs_cli_core::repo::dir_flush_log::take();

        execute_transaction(
            &f.repo,
            &mut f.idx,
            &f.device,
            CheckoutTx {
                from: &from,
                to: &to,
                ops: &[PendingOp {
                    op_type: op_type::SWITCH,
                    view: &next_view,
                    created: std::slice::from_ref(&rev_id),
                    second_input: None,
                }],
                batch: Some(batch),
                wc_state: None,
                cached_trees: None,
                head_transition: Some(HeadTransition {
                    before: old_head.clone(),
                    next: next_head.clone(),
                }),
                skip_checkout: false,
            },
        )
        .unwrap();

        assert_eq!(wc_syncfs_hook::take_count(), 1);
        let snapshots = observed.borrow();
        assert_eq!(snapshots.len(), 1);
        assert_eq!(
            snapshots[0].0, old_head_bytes,
            "errno {errno}: .ord/head must not commit before fallback dir flush"
        );
        assert!(
            snapshots[0].1,
            "errno {errno}: .ord/checkout-pending must exist before fallback dir flush"
        );

        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let sub_pos = flushed
            .iter()
            .position(|p| p == &root(&f).join("sub"))
            .expect("surviving dirty dir must be flushed via fallback");
        let ws_pos = flushed
            .iter()
            .rposition(|p| p == f.repo.workspace_dir())
            .expect("workspace metadata dir must be flushed after head/marker commit");
        assert!(
            sub_pos < ws_pos,
            "errno {errno}: surviving dirty dir must flush before workspace metadata dir: {flushed:?}"
        );
        assert_eq!(head::read(&f.repo).unwrap(), Some(next_head));
        assert!(!marker_path(&f.repo).exists());
        assert_eq!(read(&f, "sub/a.txt").unwrap(), b"v2");
    }
}

#[test]
fn pre_stage_writes_linux_rejects_intermediate_symlink_ancestor() {
    let f = setup();
    let outside_fixture = setup();
    let outside_dir = root(&outside_fixture).join("outside");
    let outside_sub = outside_dir.join("sub");
    fs::create_dir_all(&outside_sub).unwrap();
    symlink(&outside_dir, root(&f).join("link")).unwrap();

    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();
    assert_eq!(
        fs::symlink_metadata(&outside_sub).unwrap().dev(),
        repo_dev,
        "outside directory must be on the same device to exercise intermediate symlink rejection"
    );

    let entry = file(&f, b"escaped-content\n");
    let verified_dir_devs = HashMap::from([(b"link/sub".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(
        vec![(b"link/sub/escaped.txt".to_vec(), entry)],
        verified_dir_devs,
    );
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "testnonce", repo_dev, &mut out).unwrap();

    assert!(
        out.is_empty(),
        "pre-staging must refuse paths traversing an intermediate symlink"
    );
    assert!(
        fs::read_dir(&outside_sub).unwrap().next().is_none(),
        "no temporary file may be created outside the working copy via intermediate symlink"
    );
}

#[test]
fn pre_stage_writes_linux_rejects_direct_parent_symlink() {
    let f = setup();
    let outside_fixture = setup();
    let outside_dir = root(&outside_fixture).join("outside");
    fs::create_dir(&outside_dir).unwrap();
    symlink(&outside_dir, root(&f).join("dir_link")).unwrap();

    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();
    assert_eq!(
        fs::symlink_metadata(&outside_dir).unwrap().dev(),
        repo_dev,
        "outside directory must be on the same device to exercise direct parent symlink rejection"
    );

    let entry = file(&f, b"escaped-direct\n");
    let verified_dir_devs = HashMap::from([(b"dir_link".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(
        vec![(b"dir_link/escaped.txt".to_vec(), entry)],
        verified_dir_devs,
    );
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "testnonce", repo_dev, &mut out).unwrap();

    assert!(
        out.is_empty(),
        "pre-staging must refuse paths whose direct parent is a symlink"
    );
    assert!(
        fs::read_dir(&outside_dir).unwrap().next().is_none(),
        "no temporary file may be created outside the working copy via direct parent symlink"
    );
}

#[test]
fn compute_upfront_plan_and_pre_stage_writes_verify_dir_chains_and_devs() {
    let mut f = setup();
    write(&f, "real/sub/keep.txt", b"keep");
    write(&f, "sym/sub/old.txt", b"old");
    assert!(snap(&mut f));
    let from = current_tree(&f);
    let wc_state = WcState::load(&f.repo).unwrap();

    // Replace `sym` on disk with a symlink to a real directory containing `sub`
    // so `fs::symlink_metadata("sym/sub")` would see a real dir even though its
    // intermediate ancestor `sym` is a symlink.
    let target_dir = root(&f).join("sym_target");
    fs::create_dir_all(target_dir.join("sub")).unwrap();
    fs::remove_dir_all(root(&f).join("sym")).unwrap();
    symlink(&target_dir, root(&f).join("sym")).unwrap();

    let repo_dev = repo_and_wc_same_dev(&f.repo).expect("repo and wc share a device");

    // 1. Combined plan: root file, real nested dir, symlinked intermediate
    //    ancestor (also shared with a removal), and missing parent.
    let mut map = current_flat(&f);
    map = with(map, "root.txt", Some(file(&f, b"root-data")));
    map = with(map, "real/sub/new.txt", Some(file(&f, b"real-data")));
    map = with(map, "sym/sub/old.txt", None);
    map = with(map, "sym/sub/new.txt", Some(file(&f, b"sym-data")));
    map = with(map, "missing/sub/new.txt", Some(file(&f, b"missing-data")));
    let to = tree_of(&f, &map);

    let (upfront, _, _) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &to, &wc_state, None).unwrap();

    assert_eq!(
        upfront.verified_dir_devs.get(b"real".as_slice()).copied(),
        Some(repo_dev)
    );
    assert_eq!(
        upfront
            .verified_dir_devs
            .get(b"real/sub".as_slice())
            .copied(),
        Some(repo_dev)
    );
    assert!(!upfront.verified_dir_devs.contains_key(b"".as_slice()));
    assert!(
        !upfront.verified_dir_devs.contains_key(b"sym".as_slice()),
        "symlink ancestor must not be recorded in verified_dir_devs"
    );
    assert!(
        !upfront
            .verified_dir_devs
            .contains_key(b"sym/sub".as_slice()),
        "descendant of symlinked ancestor must not be recorded in verified_dir_devs"
    );
    assert!(!upfront
        .verified_dir_devs
        .contains_key(b"missing".as_slice()));
    assert!(!upfront
        .verified_dir_devs
        .contains_key(b"missing/sub".as_slice()));

    // 2. Root-level + real-directory writes pre-stage cleanly using repo_dev
    //    and verified_dir_devs.
    let mut real_map = current_flat(&f);
    real_map = with(real_map, "root.txt", Some(file(&f, b"root-ok")));
    real_map = with(real_map, "real/sub/new.txt", Some(file(&f, b"real-ok")));
    let real_to = tree_of(&f, &real_map);
    let (mut real_upfront, _, real_blobs) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &real_to, &wc_state, None).unwrap();

    let mut staged = PreStagedWrites::default();
    pre_stage_writes_linux(
        &f.repo,
        &real_upfront,
        Some(&real_blobs),
        "nonce1",
        repo_dev,
        &mut staged,
    )
    .unwrap();
    assert!(
        staged.remove(b"root.txt").is_some(),
        "root-level write should pre-stage via repo_dev"
    );
    assert!(
        staged.remove(b"real/sub/new.txt").is_some(),
        "real-dir write should pre-stage via verified_dir_devs"
    );

    // 3. Mismatched st_dev in verified_dir_devs prevents pre-staging across a
    //    mount boundary, while root-level writes still pre-stage.
    real_upfront
        .verified_dir_devs
        .insert(b"real/sub".to_vec(), repo_dev.wrapping_add(1));
    let mut cross_dev_staged = PreStagedWrites::default();
    pre_stage_writes_linux(
        &f.repo,
        &real_upfront,
        Some(&real_blobs),
        "nonce2",
        repo_dev,
        &mut cross_dev_staged,
    )
    .unwrap();
    assert!(cross_dev_staged.remove(b"root.txt").is_some());
    assert!(
        cross_dev_staged.remove(b"real/sub/new.txt").is_none(),
        "write on mismatched st_dev must not be pre-staged"
    );

    // 4. Symlinked intermediate ancestor stops pre-staging.
    let mut sym_map = current_flat(&f);
    sym_map = with(sym_map, "sym/sub/new.txt", Some(file(&f, b"sym-nope")));
    let sym_to = tree_of(&f, &sym_map);
    let (sym_upfront, _, sym_blobs) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &sym_to, &wc_state, None).unwrap();
    let mut sym_staged = PreStagedWrites::default();
    pre_stage_writes_linux(
        &f.repo,
        &sym_upfront,
        Some(&sym_blobs),
        "nonce3",
        repo_dev,
        &mut sym_staged,
    )
    .unwrap();
    assert!(
        sym_staged.is_empty(),
        "pre_stage_writes_linux must not stage into a symlinked subtree"
    );

    // 5. Missing parent directory stops pre-staging.
    let mut missing_map = current_flat(&f);
    missing_map = with(
        missing_map,
        "missing/sub/new.txt",
        Some(file(&f, b"missing-nope")),
    );
    let missing_to = tree_of(&f, &missing_map);
    let (missing_upfront, _, missing_blobs) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &missing_to, &wc_state, None).unwrap();
    let mut missing_staged = PreStagedWrites::default();
    pre_stage_writes_linux(
        &f.repo,
        &missing_upfront,
        Some(&missing_blobs),
        "nonce4",
        repo_dev,
        &mut missing_staged,
    )
    .unwrap();
    assert!(
        missing_staged.is_empty(),
        "pre_stage_writes_linux must not stage into a missing parent"
    );
}

#[test]
fn pre_stage_writes_linux_stages_files_in_normal_nested_directories() {
    let f = setup();
    let nested = root(&f).join("a").join("b");
    fs::create_dir_all(&nested).unwrap();

    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();
    let verified_dir_devs = HashMap::from([(b"a/b".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(
        vec![
            (b"a/b/one.txt".to_vec(), file(&f, b"nested-one\n")),
            (b"a/b/two.txt".to_vec(), file(&f, b"nested-two\n")),
        ],
        verified_dir_devs,
    );
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "testnonce", repo_dev, &mut out).unwrap();

    let Some(PreparedWrite::Staged {
        abs: abs_one,
        staged: Staged::Temp { temp: temp_one, .. },
        ..
    }) = out.remove(b"a/b/one.txt")
    else {
        panic!("expected a/b/one.txt to be pre-staged");
    };
    assert_eq!(abs_one, nested.join("one.txt"));
    assert_eq!(temp_one.parent(), Some(nested.as_path()));
    assert_eq!(fs::read(&temp_one).unwrap(), b"nested-one\n");

    let Some(PreparedWrite::Staged {
        abs: abs_two,
        staged: Staged::Temp { temp: temp_two, .. },
        ..
    }) = out.remove(b"a/b/two.txt")
    else {
        panic!("expected a/b/two.txt to be pre-staged");
    };
    assert_eq!(abs_two, nested.join("two.txt"));
    assert_eq!(temp_two.parent(), Some(nested.as_path()));
    assert_eq!(fs::read(&temp_two).unwrap(), b"nested-two\n");

    // Clean up temps that were removed from `out` before `out` drops.
    fs::remove_file(&temp_one).unwrap();
    fs::remove_file(&temp_two).unwrap();
}

#[test]
fn collect_surviving_dirty_dirs_checks_device_and_filters_entries() {
    let f = setup();
    let dir_a = root(&f).join("dir_a");
    let dir_b = root(&f).join("dir_b");
    let missing = root(&f).join("removed_dir");
    let sym_dir = root(&f).join("sym_dir");
    let reg_file = root(&f).join("plain.txt");

    fs::create_dir(&dir_a).unwrap();
    fs::create_dir(&dir_b).unwrap();
    symlink(&dir_a, &sym_dir).unwrap();
    fs::write(&reg_file, b"not a dir").unwrap();

    let dev = fs::symlink_metadata(&dir_a).unwrap().dev();
    let dirty: BTreeSet<_> = [dir_a.clone(), dir_b.clone(), missing, sym_dir, reg_file]
        .into_iter()
        .collect();

    let (surviving, all_same) = collect_surviving_dirty_dirs(&dirty, Some(dev)).unwrap();
    assert_eq!(surviving, vec![dir_a.clone(), dir_b.clone()]);
    assert!(
        all_same,
        "matching device with removed/symlinked/file entries should stay on expected dev"
    );

    let (surviving_mismatch, all_same_mismatch) =
        collect_surviving_dirty_dirs(&dirty, Some(dev.wrapping_add(1))).unwrap();
    assert_eq!(surviving_mismatch, vec![dir_a.clone(), dir_b.clone()]);
    assert!(
        !all_same_mismatch,
        "mismatched expected_dev must report false while preserving surviving dirs"
    );

    let (surviving_none, all_same_none) = collect_surviving_dirty_dirs(&dirty, None).unwrap();
    assert_eq!(surviving_none, vec![dir_a, dir_b]);
    assert!(
        !all_same_none,
        "None expected_dev must report false while preserving surviving dirs"
    );

    let empty = BTreeSet::new();
    let (surviving_empty, all_same_empty) =
        collect_surviving_dirty_dirs(&empty, Some(dev)).unwrap();
    assert!(surviving_empty.is_empty());
    assert!(all_same_empty);
}

#[test]
fn marker_handling_skips_planned_in_normal_mode_and_preserves_resume_semantics() {
    // 1. Mode::Normal with MarkerDirty::Planned on a non-folding volume skips
    //    `planned_dirty_dirs` and does not rewrite the marker.
    {
        let mut f = setup();
        assert!(!f.repo.config().name_folding().any());
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        fs::create_dir(root(&f).join("dir")).unwrap();
        let from = current_tree(&f);
        let mut map = current_flat(&f);
        map = with(map, "dir/b.txt", Some(file(&f, b"v2")));
        let to = tree_of(&f, &map);

        let sentinel: BTreeSet<Vec<u8>> = [b"sentinel_only".to_vec()].into_iter().collect();
        let marker = Marker {
            from: from.clone(),
            to: to.clone(),
            nonce: Some("deadbeef01".into()),
            dirty: MarkerDirty::Planned(sentinel.clone()),
        };
        write_marker(&f.repo, &marker).unwrap();

        fault::set(|p| matches!(p, Point::PathDone(1)));
        let signer = f.device.resolve().unwrap();
        let res = run_with_coalesced(
            &f.repo,
            &mut f.idx,
            signer,
            &from,
            &to,
            Mode::Normal,
            Some(marker),
            None,
            None,
            None,
        );
        fault::clear();
        assert!(res.is_err());

        let persisted = read_marker(&f.repo).unwrap().expect("marker persists");
        assert_eq!(
            persisted.dirty,
            MarkerDirty::Planned(sentinel),
            "Mode::Normal with MarkerDirty::Planned must skip planned_dirty_dirs and not rewrite marker"
        );
    }

    // 2. Mode::Normal with MarkerDirty::Pending computes and persists planned dirs.
    {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let from = current_tree(&f);
        let mut map = current_flat(&f);
        map = with(map, "dir/b.txt", Some(file(&f, b"v2")));
        let to = tree_of(&f, &map);

        let marker = Marker {
            from: from.clone(),
            to: to.clone(),
            nonce: Some("deadbeef02".into()),
            dirty: MarkerDirty::Pending,
        };
        write_marker(&f.repo, &marker).unwrap();

        fault::set(|p| matches!(p, Point::PathDone(1)));
        let signer = f.device.resolve().unwrap();
        let res = run_with_coalesced(
            &f.repo,
            &mut f.idx,
            signer,
            &from,
            &to,
            Mode::Normal,
            Some(marker),
            None,
            None,
            None,
        );
        fault::clear();
        assert!(res.is_err());

        let persisted = read_marker(&f.repo).unwrap().expect("marker persists");
        match persisted.dirty {
            MarkerDirty::Planned(dirs) => {
                assert!(dirs.contains(b"".as_slice()));
                assert!(dirs.contains(b"dir".as_slice()));
            }
            other => panic!("expected MarkerDirty::Planned, got {other:?}"),
        }
    }

    // 3. Mode::Resume with MarkerDirty::Planned still runs planned_dirty_dirs,
    //    merges new directories into the marker, and flushes workspace_dir when
    //    the planned set is already complete.
    {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let from = current_tree(&f);
        let mut map = current_flat(&f);
        map = with(map, "dir/b.txt", Some(file(&f, b"v2")));
        let to = tree_of(&f, &map);

        let sentinel: BTreeSet<Vec<u8>> = [b"sentinel_only".to_vec()].into_iter().collect();
        let marker = Marker {
            from: from.clone(),
            to: to.clone(),
            nonce: Some("deadbeef03".into()),
            dirty: MarkerDirty::Planned(sentinel),
        };
        write_marker(&f.repo, &marker).unwrap();

        fault::set(|p| matches!(p, Point::PathDone(1)));
        let signer = f.device.resolve().unwrap();
        let res = run_with_coalesced(
            &f.repo,
            &mut f.idx,
            signer,
            &from,
            &to,
            Mode::Resume,
            Some(marker),
            None,
            None,
            None,
        );
        fault::clear();
        assert!(res.is_err());

        let merged = read_marker(&f.repo).unwrap().expect("marker persists");
        match &merged.dirty {
            MarkerDirty::Planned(dirs) => {
                assert!(dirs.contains(b"sentinel_only".as_slice()));
                assert!(dirs.contains(b"".as_slice()));
                assert!(dirs.contains(b"dir".as_slice()));
            }
            other => panic!("expected merged MarkerDirty::Planned, got {other:?}"),
        }

        // Resuming again with all planned dirs already present must still flush
        // workspace_dir before Step 4 and complete cleanly.
        pqvcs_cli_core::repo::dir_flush_log::take();
        run_with_coalesced(
            &f.repo,
            &mut f.idx,
            signer,
            &from,
            &to,
            Mode::Resume,
            Some(merged),
            None,
            None,
            None,
        )
        .unwrap();
        let flushed = pqvcs_cli_core::repo::dir_flush_log::take();
        let ws_flushes = flushed
            .iter()
            .filter(|d| d.as_path() == f.repo.workspace_dir())
            .count();
        assert!(
            ws_flushes >= 2,
            "resume with unchanged planned marker must flush workspace_dir before Step 4 and on marker removal: {flushed:?}"
        );
        assert_eq!(read(&f, "dir/b.txt").unwrap(), b"v2");
        assert!(read_marker(&f.repo).unwrap().is_none());
    }

    // 4. Mode::Resume with MarkerDirty::Legacy skips planned_dirty_dirs and
    //    completes recovery cleanly.
    {
        let mut f = setup();
        write(&f, "a.txt", b"v1");
        assert!(snap(&mut f));
        let from = current_tree(&f);
        let mut map = current_flat(&f);
        map = with(map, "dir/c.txt", Some(file(&f, b"v3")));
        let to = tree_of(&f, &map);

        let marker = Marker {
            from: from.clone(),
            to: to.clone(),
            nonce: None,
            dirty: MarkerDirty::Legacy,
        };
        write_marker(&f.repo, &marker).unwrap();

        let signer = f.device.resolve().unwrap();
        run_with_coalesced(
            &f.repo,
            &mut f.idx,
            signer,
            &from,
            &to,
            Mode::Resume,
            Some(marker),
            None,
            None,
            None,
        )
        .unwrap();
        assert_eq!(read(&f, "dir/c.txt").unwrap(), b"v3");
        assert!(read_marker(&f.repo).unwrap().is_none());
    }
}
