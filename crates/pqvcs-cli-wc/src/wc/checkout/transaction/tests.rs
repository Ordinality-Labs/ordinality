use std::collections::BTreeSet;
use std::fs::{self, File};
use std::os::fd::AsFd;
use std::os::unix::fs::{symlink, MetadataExt, PermissionsExt};

use super::prestage::{create_prestaged_temp, pre_stage_writes_linux};
use super::{PreStagedWrites, PrecomputedPlan, UpfrontPlan};
use crate::wc::checkout::plan::Plan;
use crate::wc::checkout::staging::PreparedWrite;
use crate::wc::checkout::Staged;
use crate::wc::state::Entry;
use crate::wc::test_support::{file, root, setup};

fn upfront_with_writes(writes: Vec<(Vec<u8>, Entry)>) -> UpfrontPlan {
    UpfrontPlan {
        planned_dirs: BTreeSet::new(),
        precomputed: PrecomputedPlan {
            plan: Plan::default(),
            prior_unmat: BTreeSet::new(),
            from_empty: false,
            removals: Vec::new(),
            writes,
        },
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
        b"plain-data\n",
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
        b"#!/bin/sh\n",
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
    let upfront = upfront_with_writes(vec![(b"link/sub/escaped.txt".to_vec(), entry)]);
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
    let upfront = upfront_with_writes(vec![(b"dir_link/escaped.txt".to_vec(), entry)]);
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
fn pre_stage_writes_linux_stages_files_in_normal_nested_directories() {
    let f = setup();
    let nested = root(&f).join("a").join("b");
    fs::create_dir_all(&nested).unwrap();

    let upfront = upfront_with_writes(vec![
        (b"a/b/one.txt".to_vec(), file(&f, b"nested-one\n")),
        (b"a/b/two.txt".to_vec(), file(&f, b"nested-two\n")),
    ]);
    let repo_dev = fs::symlink_metadata(root(&f)).unwrap().dev();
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
