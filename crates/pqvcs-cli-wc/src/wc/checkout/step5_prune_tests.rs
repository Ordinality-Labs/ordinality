use std::collections::BTreeMap;
use std::fs;

use crate::wc::checkout::dir_cache::checkout_probe;
use crate::wc::checkout::fault::{self, Point};
use crate::wc::checkout::tests::{current_flat, tree_of, with};
use crate::wc::checkout::{checkout, reason, resume_report};
use crate::wc::state::{Entry, PathState, WcRecord, WcState};
use crate::wc::test_support::{
    file, go, read, record_restore, root, setup, snap_changed as snap, write,
};

#[test]
fn step5_skips_tree_lookups_for_added_and_modified_files() {
    let mut f = setup();

    // Initial checkout with only newly added files across nested directories.
    let mut map1 = BTreeMap::new();
    for path in [
        "a/b/c/f1.txt",
        "a/b/c/f2.txt",
        "a/b/d/f3.txt",
        "x/y/z/f4.txt",
    ] {
        map1 = with(map1, path, Some(file(&f, b"v1")));
    }
    let to1 = tree_of(&f, &map1);

    checkout_probe::reset();
    let r1 = go(&mut f, &to1);
    let c1 = checkout_probe::counts();
    assert_eq!(r1.written.len(), 4);
    assert_eq!(
        c1.step5_prune_tree_lookups, 0,
        "initial checkout of added files must trigger zero Step 5 tree lookups: {c1:?}"
    );

    // Subsequent checkout modifying existing files and adding more nested files.
    let mut map2 = current_flat(&f);
    map2 = with(map2, "a/b/c/f1.txt", Some(file(&f, b"v2-mod")));
    map2 = with(map2, "x/y/z/f4.txt", Some(file(&f, b"v2-mod")));
    map2 = with(map2, "a/b/e/f5.txt", Some(file(&f, b"v2-new")));
    map2 = with(map2, "deep/p/q/r/f6.txt", Some(file(&f, b"v2-new")));
    let to2 = tree_of(&f, &map2);

    checkout_probe::reset();
    let r2 = go(&mut f, &to2);
    let c2 = checkout_probe::counts();
    assert_eq!(r2.written.len(), 4);
    assert_eq!(
        c2.step5_prune_tree_lookups, 0,
        "checkout with only added and modified files must trigger zero Step 5 tree lookups: {c2:?}"
    );

    let state = WcState::load(&f.repo).unwrap();
    for (path, expected) in [
        ("a/b/c/f1.txt", b"v2-mod".as_slice()),
        ("a/b/c/f2.txt", b"v1".as_slice()),
        ("a/b/d/f3.txt", b"v1".as_slice()),
        ("x/y/z/f4.txt", b"v2-mod".as_slice()),
        ("a/b/e/f5.txt", b"v2-new".as_slice()),
        ("deep/p/q/r/f6.txt", b"v2-new".as_slice()),
    ] {
        assert_eq!(read(&f, path).as_deref(), Some(expected));
        assert!(
            matches!(
                state.records.get(path.as_bytes()).map(|r| &r.state),
                Some(PathState::Normal(_))
            ),
            "missing normal WcState record for {path}"
        );
    }
}

#[test]
fn step5_prunes_removals_prior_unmat_and_type_replacements() {
    let mut f = setup();
    write(&f, "removed.txt", b"bye");
    write(&f, "flip", b"file-before-dir");
    write(&f, "dir_to_file/leaf.txt", b"leaf-before-file");
    assert!(snap(&mut f));

    // Block two target paths with non-empty untracked directories so they
    // become Unmaterialized in WcState (and therefore enter prior_unmat next).
    fs::create_dir_all(root(&f).join("unmat_removed")).unwrap();
    fs::write(root(&f).join("unmat_removed/keep.txt"), b"untracked").unwrap();
    fs::create_dir_all(root(&f).join("unmat_revived")).unwrap();
    fs::write(root(&f).join("unmat_revived/keep.txt"), b"untracked").unwrap();

    let mut map1 = current_flat(&f);
    map1 = with(map1, "unmat_removed", Some(file(&f, b"blocked-gone")));
    map1 = with(map1, "unmat_revived", Some(file(&f, b"blocked-v1")));
    let to1 = tree_of(&f, &map1);
    let r1 = go(&mut f, &to1);
    assert!(r1.unmaterialized.contains(&b"unmat_removed".to_vec()));
    assert!(r1.unmaterialized.contains(&b"unmat_revived".to_vec()));

    // Clear the blocker on unmat_revived so the next checkout materializes it
    // (present in both prior_unmat and plan.diff with new.is_some()), while
    // removing unmat_removed, removing removed.txt, replacing file `flip` with
    // `flip/child.txt`, and replacing `dir_to_file/leaf.txt` with `dir_to_file`.
    fs::remove_dir_all(root(&f).join("unmat_revived")).unwrap();

    let mut map2 = current_flat(&f);
    map2 = with(map2, "removed.txt", None);
    map2 = with(map2, "unmat_removed", None);
    map2 = with(map2, "unmat_revived", Some(file(&f, b"revived-v2")));
    map2 = with(map2, "flip", None);
    map2 = with(map2, "flip/child.txt", Some(file(&f, b"child-after-file")));
    map2 = with(map2, "dir_to_file/leaf.txt", None);
    map2 = with(map2, "dir_to_file", Some(file(&f, b"file-after-dir")));
    let to2 = tree_of(&f, &map2);

    let r2 = go(&mut f, &to2);
    assert!(r2.unmaterialized.is_empty(), "{r2:?}");

    let state = WcState::load(&f.repo).unwrap();
    assert!(!state.records.contains_key(b"removed.txt".as_slice()));
    assert!(!state.records.contains_key(b"unmat_removed".as_slice()));
    assert!(!state.records.contains_key(b"flip".as_slice()));
    assert!(!state
        .records
        .contains_key(b"dir_to_file/leaf.txt".as_slice()));
    assert!(matches!(
        state
            .records
            .get(b"unmat_revived".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
    assert!(matches!(
        state
            .records
            .get(b"flip/child.txt".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
    assert!(matches!(
        state
            .records
            .get(b"dir_to_file".as_slice())
            .map(|r| &r.state),
        Some(PathState::Normal(_))
    ));
    assert_eq!(
        read(&f, "unmat_revived").as_deref(),
        Some(b"revived-v2".as_slice())
    );
    assert_eq!(
        read(&f, "flip/child.txt").as_deref(),
        Some(b"child-after-file".as_slice())
    );
    assert_eq!(
        read(&f, "dir_to_file").as_deref(),
        Some(b"file-after-dir".as_slice())
    );

    // Also verify a stale prior_unmat record absent from both `from` and `to`
    // is pruned via the prior_unmat Step 5 candidate pass.
    let stale_entry: Entry = file(&f, b"stale-unmat");
    let mut injected = WcState::load(&f.repo).unwrap();
    injected.records.insert(
        b"orphan_unmat".to_vec(),
        WcRecord {
            state: PathState::Unmaterialized {
                entry: stale_entry,
                reason: reason::DIRECTORY_IN_THE_WAY.to_vec(),
            },
            size: 0,
            mtime_ns: 0,
            fingerprint: None,
        },
    );
    injected.save(&f.repo).unwrap();

    let to3 = tree_of(&f, &current_flat(&f));
    checkout_probe::reset();
    let _r3 = go(&mut f, &to3);
    let c3 = checkout_probe::counts();
    assert_eq!(
        c3.step5_prune_tree_lookups, 1,
        "stale prior_unmat record should trigger one Step 5 check and be pruned: {c3:?}"
    );
    let state_after = WcState::load(&f.repo).unwrap();
    assert!(!state_after.records.contains_key(b"orphan_unmat".as_slice()));
}

#[test]
fn step5_prunes_stale_ancestor_when_step4_runtime_unmat_leaves_no_materialized_descendants() {
    let mut f = setup();
    write(&f, "pkg/old.txt", b"old");
    assert!(snap(&mut f));

    // Inject a stale WcState record at the ancestor directory `pkg` (absent
    // from `to` as a leaf) and place an untracked file inside `pkg/blocked/`
    // so Step 4 runtime-unmaterializes `pkg/blocked` (DIRECTORY_IN_THE_WAY),
    // leaving `pkg` with no materialized descendants.
    let stale_ancestor_entry = file(&f, b"stale-ancestor");
    let mut state = WcState::load(&f.repo).unwrap();
    state.records.insert(
        b"pkg".to_vec(),
        WcRecord {
            state: PathState::Normal(stale_ancestor_entry),
            size: 14,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.save(&f.repo).unwrap();

    fs::create_dir_all(root(&f).join("pkg/blocked")).unwrap();
    fs::write(root(&f).join("pkg/blocked/keep.txt"), b"untracked").unwrap();

    let mut target = current_flat(&f);
    target = with(target, "pkg/old.txt", None);
    target = with(target, "pkg/blocked", Some(file(&f, b"new-blocked")));
    let to = tree_of(&f, &target);

    let report = go(&mut f, &to);
    assert_eq!(report.unmaterialized, vec![b"pkg/blocked".to_vec()]);

    let after = WcState::load(&f.repo).unwrap();
    assert!(
        !after.records.contains_key(b"pkg".as_slice()),
        "stale ancestor record `pkg` must be pruned when its only descendant is runtime-unmaterialized"
    );
    assert!(!after.records.contains_key(b"pkg/old.txt".as_slice()));
    assert!(matches!(
        after.records.get(b"pkg/blocked".as_slice()).map(|r| &r.state),
        Some(PathState::Unmaterialized { reason: r, .. }) if r == reason::DIRECTORY_IN_THE_WAY
    ));
}

#[test]
fn step5_ancestor_pass_prunes_stale_ancestor_when_child_is_left() {
    let mut f = setup();
    write(&f, "pkg/old.txt", b"v1");
    assert!(snap(&mut f));

    let to = tree_of(&f, &BTreeMap::new());
    let from = record_restore(&mut f, &to);
    fault::set(|p| *p == Point::Started);
    let crashed = checkout(&f.repo, &mut f.idx, &f.device, &from, &to);
    fault::clear();
    assert!(crashed.is_err());

    // Modify `pkg/old.txt` so resume leaves it (`Action::Left`, which does not
    // drop ancestors in Step 4), and inject a stale `WcRecord` at `pkg` so
    // Step 5 itself must check and prune the ancestor.
    write(&f, "pkg/old.txt", b"local-edit");
    let stale_entry = file(&f, b"stale-pkg");
    let mut state = WcState::load(&f.repo).unwrap();
    state.records.insert(
        b"pkg".to_vec(),
        WcRecord {
            state: PathState::Normal(stale_entry),
            size: 9,
            mtime_ns: 1,
            fingerprint: None,
        },
    );
    state.save(&f.repo).unwrap();

    checkout_probe::reset();
    let resumed = resume_report(&f.repo, &mut f.idx, &f.device)
        .unwrap()
        .unwrap();
    let counts = checkout_probe::counts();
    assert!(resumed.left.contains(&b"pkg/old.txt".to_vec()));
    assert_eq!(
        counts.step5_prune_tree_lookups, 1,
        "Step 5 must check the surviving stale ancestor record `pkg`: {counts:?}"
    );

    let after = WcState::load(&f.repo).unwrap();
    assert!(
        !after.records.contains_key(b"pkg".as_slice()),
        "Step 5 must prune stale ancestor record `pkg`"
    );
    assert!(
        after.records.contains_key(b"pkg/old.txt".as_slice()),
        "left child record `pkg/old.txt` must be retained"
    );
}
