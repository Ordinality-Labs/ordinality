#![cfg(unix)]

use std::collections::BTreeSet;
use std::fs::{self, File};
use std::io;
use std::os::unix::fs::{symlink, PermissionsExt};

use super::dir_cache::{checkout_probe, DirFdCache, DirLookup, DirRead};
use super::{CliError, Ctx, NameFolding, ObjectId, TreeCache, WcState};
use crate::wc::test_support::{current_tree, root, setup};

fn new_ctx<'a>(
    f: &'a mut pqvcs_cli_core::ops::test_support::Fixture,
    to: &ObjectId,
    folding: NameFolding,
) -> Ctx<'a> {
    let from = current_tree(f);
    let cache = TreeCache::new(f.repo.store());
    let parent = f.idx.current_view().unwrap().clone();
    let mut ctx = Ctx::new(
        &f.repo,
        &mut f.idx,
        &f.device,
        WcState::default(),
        parent,
        &from,
        to,
        BTreeSet::new(),
        cache,
        false,
        None,
    )
    .unwrap();
    ctx.folding = folding;
    ctx
}

#[test]
fn dir_fd_cache_read_dir_distinguishes_open_absent_blocked_and_search_only() {
    let f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("a/b")).unwrap();
    fs::write(wc_root.join("a/b/alpha.txt"), b"ok").unwrap();
    fs::write(wc_root.join("regular_file"), b"not a dir").unwrap();

    let outside = setup();
    let outside_dir = root(&outside);
    fs::write(outside_dir.join("escaped.txt"), b"nope").unwrap();
    symlink(&outside_dir, wc_root.join("sym_dir")).unwrap();

    let search_only = wc_root.join("search_only");
    fs::create_dir(&search_only).unwrap();
    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o100)).unwrap();
    let enforce_perms = File::open(&search_only).is_err();

    let mut cache = DirFdCache::new(&wc_root, 16, NameFolding::default()).unwrap();

    // Open root and nested real directory.
    let mut names = BTreeSet::new();
    match cache.read_dir(&wc_root, b"a/b").unwrap() {
        DirRead::Open { dir, .. } => {
            for entry in dir {
                let raw = entry.unwrap().file_name().to_bytes().to_vec();
                if raw != b"." && raw != b".." {
                    names.insert(raw);
                }
            }
        }
        _ => panic!("expected DirRead::Open for a/b"),
    }
    assert_eq!(names, BTreeSet::from([b"alpha.txt".to_vec()]));

    // Absent directory.
    assert!(matches!(
        cache.read_dir(&wc_root, b"missing/sub").unwrap(),
        DirRead::Absent
    ));

    // Symlink-blocked and file-blocked ancestors.
    assert!(matches!(
        cache.read_dir(&wc_root, b"sym_dir/sub").unwrap(),
        DirRead::Blocked(ref b) if b == b"sym_dir"
    ));
    assert!(matches!(
        cache.read_dir(&wc_root, b"regular_file/sub").unwrap(),
        DirRead::Blocked(ref b) if b == b"regular_file"
    ));

    // Search-only directory (`0o100`).
    if enforce_perms {
        assert!(matches!(
            cache.read_dir(&wc_root, b"search_only").unwrap(),
            DirRead::Unreadable
        ));
    }

    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn ensure_listing_uses_cached_fd_against_symlink_swap_and_handles_search_only_and_blocked() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("dir")).unwrap();
    fs::write(wc_root.join("dir/real_entry.txt"), b"real").unwrap();

    let outside = setup();
    let outside_dir = root(&outside);
    fs::write(outside_dir.join("outside_secret.txt"), b"secret").unwrap();
    symlink(&outside_dir, wc_root.join("sym_blocker")).unwrap();

    let search_only = wc_root.join("search_only");
    fs::create_dir(&search_only).unwrap();
    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o100)).unwrap();
    let enforce_perms = File::open(&search_only).is_err();

    let to = current_tree(&f);
    let mut ctx = new_ctx(&mut f, &to, NameFolding::default());

    // Pin `dir` in `dir_cache`, then swap `dir` on disk to a symlink pointing outside.
    assert!(matches!(
        ctx.dir_cache.resolve(&wc_root, b"dir").unwrap(),
        DirLookup::Dir(_)
    ));
    let moved_aside = wc_root.join("dir_moved_aside");
    pqvcs_kernel::atomic_rename::rename_with_retry(&wc_root.join("dir"), &moved_aside).unwrap();
    symlink(&outside_dir, wc_root.join("dir")).unwrap();

    // `ensure_listing` must read from the pinned cached FD, not the swapped symlink.
    let listed = ctx.ensure_listing(b"dir").unwrap().unwrap();
    assert!(listed.contains_key(b"real_entry.txt".as_slice()));
    assert!(!listed.contains_key(b"outside_secret.txt".as_slice()));
    assert_eq!(ctx.listing_reads, 1);

    // Repeated calls hit `self.listings` without re-reading.
    let _ = ctx.ensure_listing(b"dir").unwrap();
    assert_eq!(ctx.listing_reads, 1);

    // Absent and symlink-blocked directories yield empty listings.
    assert!(ctx
        .ensure_listing(b"absent/dir")
        .unwrap()
        .unwrap()
        .is_empty());
    assert!(ctx
        .ensure_listing(b"sym_blocker/sub")
        .unwrap()
        .unwrap()
        .is_empty());

    // Search-only directory yields `Ok(None)`.
    if enforce_perms {
        assert!(ctx.ensure_listing(b"search_only").unwrap().is_none());
    }

    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn clear_alias_dir_uses_cached_parent_fd_and_preserves_cache_on_non_empty_dir() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("parent/AliasDir")).unwrap();
    fs::create_dir_all(wc_root.join("parent/NonEmpty")).unwrap();
    fs::write(wc_root.join("parent/NonEmpty/child.txt"), b"keep").unwrap();

    let outside = setup();
    let outside_dir = root(&outside);
    let outside_alias = outside_dir.join("AliasDir");
    fs::create_dir(&outside_alias).unwrap();

    let to = current_tree(&f);
    let mut ctx = new_ctx(&mut f, &to, NameFolding::default());

    assert!(matches!(
        ctx.dir_cache.resolve(&wc_root, b"parent/NonEmpty").unwrap(),
        DirLookup::Dir(_)
    ));
    assert!(ctx.dir_cache.contains(b"parent"));
    assert!(ctx.dir_cache.contains(b"parent/NonEmpty"));

    // Failing to remove a non-empty directory must return false without
    // invalidating its cached FD.
    assert!(!ctx.clear_alias_dir(b"parent/NonEmpty").unwrap());
    assert!(ctx.dir_cache.contains(b"parent/NonEmpty"));

    // Swap `parent` on disk to a symlink pointing outside; `clear_alias_dir`
    // must unlink `AliasDir` inside the pinned `parent` FD, never outside.
    let moved_parent = wc_root.join("parent_moved");
    pqvcs_kernel::atomic_rename::rename_with_retry(&wc_root.join("parent"), &moved_parent).unwrap();
    symlink(&outside_dir, wc_root.join("parent")).unwrap();

    assert!(ctx.clear_alias_dir(b"parent/AliasDir").unwrap());
    assert!(!moved_parent.join("AliasDir").exists());
    assert!(
        outside_alias.exists(),
        "clear_alias_dir must not follow swapped ancestor symlink outside working copy"
    );
}

#[test]
fn cleanup_abandoned_temps_uses_fd_anchored_ops_and_respects_strict_staging() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("sub")).unwrap();
    let outside = setup();
    let outside_dir = root(&outside);
    let outside_target = outside_dir.join("target.txt");
    fs::write(&outside_target, b"outside").unwrap();
    let outside_temp = outside_dir.join(".x.ord-tmp-deadbeef-9");
    fs::write(&outside_temp, b"outside temp").unwrap();

    let temp_file = wc_root.join("sub/.f.ord-tmp-deadbeef-1");
    let temp_link = wc_root.join("sub/.l.ord-tmp-deadbeef-2");
    let temp_dir = wc_root.join("sub/.d.ord-tmp-deadbeef-3");
    let keep_file = wc_root.join("sub/keep.txt");
    fs::write(&temp_file, b"tmp").unwrap();
    symlink(&outside_target, &temp_link).unwrap();
    fs::create_dir(&temp_dir).unwrap();
    fs::write(&keep_file, b"keep").unwrap();
    symlink(&outside_dir, wc_root.join("sym_anc")).unwrap();

    let search_only = wc_root.join("search_only");
    fs::create_dir(&search_only).unwrap();
    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o100)).unwrap();
    let enforce_perms = File::open(&search_only).is_err();

    let to = current_tree(&f);
    let mut ctx = new_ctx(&mut f, &to, NameFolding::default());

    let staging = BTreeSet::from([b"sub".to_vec(), b"sym_anc".to_vec()]);
    ctx.cleanup_abandoned_temps("deadbeef", &staging).unwrap();

    assert!(!temp_file.exists(), "abandoned temp file should be removed");
    assert!(
        fs::symlink_metadata(&temp_link).is_err(),
        "abandoned temp symlink should be removed"
    );
    assert!(
        outside_target.exists(),
        "removing temp symlink must not touch its target"
    );
    assert!(temp_dir.is_dir(), "temp directory must not be removed");
    assert!(keep_file.exists(), "non-temp file must be preserved");
    assert!(
        outside_temp.exists(),
        "symlinked ancestor must be skipped without following"
    );

    // Search-only directory in `staging` fails strict recovery, while a
    // non-staging search-only directory is skipped.
    if enforce_perms {
        let non_staging = BTreeSet::new();
        // `search_only` is not in `staging` and not in `to_root`, so test both
        // strict failure (in `staging`) and non-strict skip via a tree containing it.
        ctx.cleanup_abandoned_temps("deadbeef", &non_staging)
            .unwrap();

        let strict_staging = BTreeSet::from([b"search_only".to_vec()]);
        let err = ctx
            .cleanup_abandoned_temps("deadbeef", &strict_staging)
            .unwrap_err();
        assert!(
            matches!(
                err,
                CliError::Io { ref path, ref source }
                    if path == &search_only && source.kind() == io::ErrorKind::PermissionDenied
            ),
            "expected PermissionDenied for unreadable staging dir, got {err:?}"
        );
    }

    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o755)).unwrap();
}

#[test]
fn note_surviving_dir_and_ancestors_reuse_cached_fds_and_skip_symlink_blocked_prefixes() {
    let mut f = setup();
    let wc_root = root(&f);
    fs::create_dir_all(wc_root.join("a/b/c")).unwrap();
    let outside = setup();
    let outside_dir = root(&outside);
    fs::create_dir_all(outside_dir.join("deep")).unwrap();
    symlink(&outside_dir, wc_root.join("a/sym")).unwrap();

    let search_only = wc_root.join("search_only");
    fs::create_dir(&search_only).unwrap();
    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o100)).unwrap();

    let to = current_tree(&f);
    let mut ctx = new_ctx(&mut f, &to, NameFolding::default());

    // First call resolves and caches `a`, `a/b`, `a/b/c`.
    ctx.note_surviving_dir(b"a/b/c").unwrap();
    assert!(ctx.dirty_dirs.contains(&wc_root.join("a/b/c")));

    // Warm-cache calls must perform zero additional ancestor lookups.
    checkout_probe::reset();
    ctx.note_surviving_dir(b"a/b/c").unwrap();
    ctx.note_surviving_ancestors(b"a/b/c/file.txt").unwrap();
    assert_eq!(
        checkout_probe::counts().ancestor_lookups,
        0,
        "warm-cache surviving-dir checks must not perform redundant ancestor lookups"
    );
    assert!(ctx.dirty_dirs.contains(&wc_root));
    assert!(ctx.dirty_dirs.contains(&wc_root.join("a")));
    assert!(ctx.dirty_dirs.contains(&wc_root.join("a/b")));
    assert!(ctx.dirty_dirs.contains(&wc_root.join("a/b/c")));

    // Symlink-blocked paths must record only real prefixes before the symlink.
    ctx.dirty_dirs.clear();
    ctx.note_surviving_dir(b"a/sym/deep").unwrap();
    assert!(ctx.dirty_dirs.is_empty());

    ctx.note_surviving_ancestors(b"a/sym/deep/file.txt")
        .unwrap();
    assert!(ctx.dirty_dirs.contains(&wc_root));
    assert!(ctx.dirty_dirs.contains(&wc_root.join("a")));
    assert!(!ctx.dirty_dirs.contains(&wc_root.join("a/sym")));
    assert!(!ctx.dirty_dirs.contains(&wc_root.join("a/sym/deep")));

    // Search-only real directory is still noted as surviving.
    ctx.note_surviving_dir(b"search_only").unwrap();
    assert!(ctx.dirty_dirs.contains(&search_only));

    fs::set_permissions(&search_only, fs::Permissions::from_mode(0o755)).unwrap();
}
