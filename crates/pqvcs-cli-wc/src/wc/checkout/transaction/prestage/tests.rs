use std::collections::{BTreeSet, HashMap};
use std::fs;
use std::os::unix::fs::MetadataExt;

use pqvcs_cli_core::ops::PendingOp;
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::{Change, ChangeId, EntryKind};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use super::super::{
    compute_upfront_plan, execute_transaction, repo_and_wc_same_dev, CheckoutTx, PreStagedWrites,
    PrecomputedPlan, UpfrontPlan,
};
use super::pre_stage_writes_linux;
use crate::wc::checkout::plan::Plan;
use crate::wc::checkout::sync::syncfs_hook as wc_syncfs_hook;
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::state::{Entry, WcState};
use crate::wc::test_support::{
    blob, current_tree, file, read, root, setup, snap_changed as snap, write,
};

fn symlink_entry(f: &pqvcs_cli_core::ops::test_support::Fixture, target: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::Symlink,
        target: blob(f, target),
    }
}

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
fn leading_symlink_does_not_block_prestaging_later_regular_files() {
    let f = setup();
    fs::create_dir_all(root(&f).join("existing")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let writes = vec![
        (b"0_link".to_vec(), symlink_entry(&f, b"z_root.txt")),
        (b"z_root.txt".to_vec(), file(&f, b"root-content\n")),
        (b"existing/file.txt".to_vec(), file(&f, b"nested-content\n")),
    ];
    let verified_dir_devs = HashMap::from([(b"existing".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-sym", repo_dev, &mut out).unwrap();

    assert!(
        out.remove(b"0_link").is_none(),
        "symlink entry itself must not be pre-staged"
    );
    assert!(
        out.remove(b"z_root.txt").is_some(),
        "regular file after leading symlink must still be pre-staged"
    );
    assert!(
        out.remove(b"existing/file.txt").is_some(),
        "nested regular file after leading symlink must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn leading_missing_parent_does_not_block_prestaging_later_regular_files() {
    let f = setup();
    fs::create_dir_all(root(&f).join("existing")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let writes = vec![
        (b"a_missing/new.txt".to_vec(), file(&f, b"missing-parent\n")),
        (b"existing/ok.txt".to_vec(), file(&f, b"existing-parent\n")),
    ];
    let verified_dir_devs = HashMap::from([(b"existing".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-miss", repo_dev, &mut out).unwrap();

    assert!(
        out.remove(b"a_missing/new.txt").is_none(),
        "write in missing parent directory must not be pre-staged"
    );
    assert!(
        out.remove(b"existing/ok.txt").is_some(),
        "write in existing directory after missing-parent write must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn leading_cross_device_parent_does_not_block_prestaging_later_regular_files() {
    let f = setup();
    fs::create_dir_all(root(&f).join("a_other_dev")).unwrap();
    fs::create_dir_all(root(&f).join("b_same_dev")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    let writes = vec![
        (b"a_other_dev/x.txt".to_vec(), file(&f, b"other-dev\n")),
        (b"b_same_dev/y.txt".to_vec(), file(&f, b"same-dev\n")),
    ];
    let verified_dir_devs = HashMap::from([
        (b"a_other_dev".to_vec(), repo_dev.wrapping_add(1)),
        (b"b_same_dev".to_vec(), repo_dev),
    ]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-xdev", repo_dev, &mut out).unwrap();

    assert!(
        out.remove(b"a_other_dev/x.txt").is_none(),
        "write on cross-device parent must not be pre-staged"
    );
    assert!(
        out.remove(b"b_same_dev/y.txt").is_some(),
        "write on same-device parent after cross-device parent must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn descendants_of_skipped_writes_stay_unstaged_while_unrelated_writes_prestage() {
    let f = setup();
    fs::create_dir_all(root(&f).join("a")).unwrap();
    fs::create_dir_all(root(&f).join("b")).unwrap();
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();

    // `a` is a skipped symlink write; `a/child.txt` is its descendant and must
    // trigger `ancestor_conflict` even though `a` exists on disk as a real dir.
    // `b/ok.txt` is unrelated and must still pre-stage.
    let writes = vec![
        (b"a".to_vec(), symlink_entry(&f, b"target")),
        (b"a/child.txt".to_vec(), file(&f, b"descendant\n")),
        (b"b/ok.txt".to_vec(), file(&f, b"unrelated\n")),
    ];
    let verified_dir_devs = HashMap::from([(b"a".to_vec(), repo_dev), (b"b".to_vec(), repo_dev)]);
    let upfront = upfront_with_writes(writes, verified_dir_devs);
    let mut out = PreStagedWrites::default();

    pre_stage_writes_linux(&f.repo, &upfront, None, "nonce-anc", repo_dev, &mut out).unwrap();

    assert!(out.remove(b"a").is_none());
    assert!(
        out.remove(b"a/child.txt").is_none(),
        "descendant of skipped write must trigger ancestor_conflict and remain un-staged"
    );
    assert!(
        out.remove(b"b/ok.txt").is_some(),
        "unrelated regular file must still be pre-staged"
    );
    assert!(out.is_empty());
}

#[test]
fn coalesced_transaction_commits_prestaged_writes_around_leading_symlink_and_new_dir() {
    let mut f = setup();
    write(&f, "existing/keep.txt", b"keep");
    assert!(snap(&mut f));

    let from = current_tree(&f);
    let wc_state = WcState::load(&f.repo).unwrap();
    let repo_dev = repo_and_wc_same_dev(&f.repo).expect("repo and wc share a device");

    let mut map = current_flat(&f);
    // Leading depth-0 symlink (sorts before z_root.txt and depth-1 files).
    map = with(map, "0_link", Some(symlink_entry(&f, b"z_root.txt")));
    // Eligible depth-0 regular file after the symlink.
    map = with(map, "z_root.txt", Some(file(&f, b"root-v2")));
    // Unstaged depth-1 file in a brand-new directory (sorts before `existing/*`).
    map = with(map, "a_newdir/created.txt", Some(file(&f, b"in-new-dir")));
    // Several eligible depth-1 regular files in an already-existing directory
    // (enough to trigger write_entries_syncfs if they fell back to ctx.write_entries).
    for i in 0..8usize {
        let path = format!("existing/f{i}.txt");
        let body = format!("body-{i}");
        map = with(map, &path, Some(file(&f, body.as_bytes())));
    }
    let to = tree_of(&f, &map);

    // First verify pre_stage_writes_linux itself pre-stages all eligible files
    // despite the leading symlink and missing-parent entry.
    let (upfront, _, blobs) =
        compute_upfront_plan(&f.repo, f.repo.store(), &from, &to, &wc_state, None).unwrap();
    let mut staged = PreStagedWrites::default();
    pre_stage_writes_linux(
        &f.repo,
        &upfront,
        Some(&blobs),
        "nonce-plan",
        repo_dev,
        &mut staged,
    )
    .unwrap();
    assert!(staged.remove(b"0_link").is_none());
    assert!(staged.remove(b"a_newdir/created.txt").is_none());
    staged
        .remove(b"z_root.txt")
        .expect("z_root.txt should be pre-staged")
        .cleanup();
    for i in 0..8usize {
        let path = format!("existing/f{i}.txt");
        staged
            .remove(path.as_bytes())
            .unwrap_or_else(|| panic!("expected {path} to be pre-staged"))
            .cleanup();
    }
    assert!(staged.is_empty());
    drop(staged);

    // Now run the full coalesced transaction end-to-end.
    let batch = f.repo.store().batch();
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

    wc_syncfs_hook::reset();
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
            head_transition: None,
            skip_checkout: false,
        },
    )
    .unwrap();

    // Only Barrier 3 (`finalize_coalesced`) should invoke wc `syncfs_dir`;
    // the 9 pre-staged regular files must NOT fall back into a `write_entries_syncfs` wave.
    assert_eq!(
        wc_syncfs_hook::take_count(),
        1,
        "pre-staged writes must commit without triggering an extra write_entries_syncfs barrier"
    );

    assert_eq!(
        fs::read_link(root(&f).join("0_link")).unwrap(),
        std::path::PathBuf::from("z_root.txt")
    );
    assert_eq!(read(&f, "z_root.txt").unwrap(), b"root-v2");
    assert_eq!(read(&f, "a_newdir/created.txt").unwrap(), b"in-new-dir");
    for i in 0..8usize {
        let path = format!("existing/f{i}.txt");
        let expected = format!("body-{i}");
        assert_eq!(read(&f, &path).unwrap(), expected.as_bytes());
    }
}
