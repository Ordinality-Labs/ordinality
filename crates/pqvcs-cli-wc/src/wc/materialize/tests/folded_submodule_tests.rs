use std::collections::HashMap;
use std::fs;

use pqvcs_cli_core::error::CliError;
use pqvcs_kernel::hash::HashAlgorithm;
use pqvcs_kernel::history::EntryKind;
use pqvcs_kernel::store::MemoryStore;

use super::{
    canonical_folding, case_folding, empty_tree, file_entry, make_temp_dir, materialize_tree_diff,
    materialize_tree_full, store_blob, submodule_entry, tree_from_entries, Materializer,
};
use crate::wc::materialize::plan::{plan_tree_diff, plan_tree_full};
use crate::wc::materialize::remove::dir_tree_contains_repo_marker_path;
use crate::wc::portable::NameFolding;
use crate::wc::state::Entry;

fn symlink_entry(store: &MemoryStore, target: &[u8]) -> Entry {
    Entry {
        kind: EntryKind::Symlink,
        target: store_blob(store, target),
    }
}

#[test]
fn materialize_diff_preserves_case_folded_direct_submodule_collisions() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let sub = submodule_entry(&store, 0x21);

    let with_sub = tree_from_entries(
        &store,
        &[
            (b"Sub", sub.clone()),
            (b"keep.txt", file_entry(&store, b"v1")),
        ],
    );
    let to_file = tree_from_entries(
        &store,
        &[
            (b"sub", file_entry(&store, b"clobber")),
            (b"keep.txt", file_entry(&store, b"v2")),
        ],
    );
    let to_symlink = tree_from_entries(
        &store,
        &[
            (b"sub", symlink_entry(&store, b"keep.txt")),
            (b"keep.txt", file_entry(&store, b"v3")),
        ],
    );
    let to_dir = tree_from_entries(
        &store,
        &[
            (b"sub/child.txt", file_entry(&store, b"nested-clobber")),
            (b"keep.txt", file_entry(&store, b"v4")),
        ],
    );

    // Planner suppresses writes to `sub` (file, symlink, or dir) when `Sub` is a submodule.
    let diff_file = plan_tree_diff(&store, &with_sub, &to_file, case_folding()).unwrap();
    assert!(
        diff_file.writes.iter().all(|(p, _)| p != b"sub"),
        "folded file write over submodule must be suppressed: {:?}",
        diff_file.writes.iter().map(|(p, _)| p).collect::<Vec<_>>()
    );
    let diff_sym = plan_tree_diff(&store, &with_sub, &to_symlink, case_folding()).unwrap();
    assert!(diff_sym.writes.iter().all(|(p, _)| p != b"sub"));
    let diff_dir = plan_tree_diff(&store, &with_sub, &to_dir, case_folding()).unwrap();
    assert!(diff_dir.writes.iter().all(|(p, _)| !p.starts_with(b"sub/")));

    // Materializing `Sub` (submodule) -> `sub` (file/symlink/dir) leaves `Sub/.git` intact
    // and updates sibling `keep.txt`.
    let root = make_temp_dir("folded-direct-sub");
    fs::create_dir_all(root.path().join("Sub/.git")).unwrap();
    fs::write(root.path().join("Sub/.git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(root.path().join("keep.txt"), b"v1").unwrap();

    materialize_tree_diff(&store, root.path(), &with_sub, &to_file, case_folding()).unwrap();
    assert_eq!(
        fs::read(root.path().join("Sub/.git/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert!(!root.path().join("sub").is_file());
    assert_eq!(fs::read(root.path().join("keep.txt")).unwrap(), b"v2");

    materialize_tree_diff(&store, root.path(), &with_sub, &to_symlink, case_folding()).unwrap();
    assert_eq!(
        fs::read(root.path().join("Sub/.git/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert_eq!(fs::read(root.path().join("keep.txt")).unwrap(), b"v3");

    materialize_tree_diff(&store, root.path(), &with_sub, &to_dir, case_folding()).unwrap();
    assert_eq!(
        fs::read(root.path().join("Sub/.git/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert!(!root.path().join("sub/child.txt").exists());
    assert_eq!(fs::read(root.path().join("keep.txt")).unwrap(), b"v4");

    // Reverse direction (`sub` dir -> `Sub` submodule): suppresses removal of `sub/child.txt`.
    let rev_plan = plan_tree_diff(&store, &to_dir, &with_sub, case_folding()).unwrap();
    assert!(
        rev_plan.removals.iter().all(|p| !p.starts_with(b"sub/")),
        "folded removal colliding with target submodule must be suppressed"
    );
}

#[test]
fn materialize_diff_preserves_normalization_folded_submodule_collisions() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let sub = submodule_entry(&store, 0x22);
    let nfd = "cafe\u{301}".as_bytes();
    let nfc = "caf\u{e9}".as_bytes();

    let with_nfd_sub = tree_from_entries(
        &store,
        &[
            (nfd, sub.clone()),
            (b"sibling.txt", file_entry(&store, b"a")),
        ],
    );
    let to_nfc_file = tree_from_entries(
        &store,
        &[
            (nfc, file_entry(&store, b"overwrite")),
            (b"sibling.txt", file_entry(&store, b"b")),
        ],
    );

    let plan = plan_tree_diff(&store, &with_nfd_sub, &to_nfc_file, canonical_folding()).unwrap();
    assert!(plan.writes.iter().all(|(p, _)| p.as_slice() != nfc));

    let root = make_temp_dir("norm-direct-sub");
    let sub_dir = root.path().join("cafe\u{301}");
    fs::create_dir_all(sub_dir.join(".git")).unwrap();
    fs::write(sub_dir.join(".git/HEAD"), b"ref: refs/heads/main\n").unwrap();
    fs::write(root.path().join("sibling.txt"), b"a").unwrap();

    materialize_tree_diff(
        &store,
        root.path(),
        &with_nfd_sub,
        &to_nfc_file,
        canonical_folding(),
    )
    .unwrap();
    assert_eq!(
        fs::read(sub_dir.join(".git/HEAD")).unwrap(),
        b"ref: refs/heads/main\n"
    );
    assert_eq!(fs::read(root.path().join("sibling.txt")).unwrap(), b"b");
}

#[test]
fn materialize_diff_preserves_folded_nested_submodule_collisions() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let sub = submodule_entry(&store, 0x23);

    // Case-folded nested submodule: `Sub/nested` (Submodule) + `Sub/other.txt` -> `sub` (File).
    let with_nested = tree_from_entries(
        &store,
        &[
            (b"Sub/nested", sub.clone()),
            (b"Sub/other.txt", file_entry(&store, b"remove-me")),
            (b"sibling.txt", file_entry(&store, b"v1")),
        ],
    );
    let replaced_by_file = tree_from_entries(
        &store,
        &[
            (b"sub", file_entry(&store, b"file-clobber")),
            (b"sibling.txt", file_entry(&store, b"v2")),
        ],
    );
    let replaced_by_symlink = tree_from_entries(
        &store,
        &[
            (b"sub", symlink_entry(&store, b"sibling.txt")),
            (b"sibling.txt", file_entry(&store, b"v3")),
        ],
    );
    let replaced_by_dir = tree_from_entries(
        &store,
        &[
            (b"sub/nested", file_entry(&store, b"clobber-nested")),
            (b"sibling.txt", file_entry(&store, b"v4")),
        ],
    );

    let root = make_temp_dir("folded-nested-sub");
    fs::create_dir_all(root.path().join("Sub/nested/.git")).unwrap();
    fs::write(root.path().join("Sub/nested/.git/HEAD"), b"nested-head\n").unwrap();
    fs::write(root.path().join("Sub/other.txt"), b"remove-me").unwrap();
    fs::write(root.path().join("sibling.txt"), b"v1").unwrap();

    materialize_tree_diff(
        &store,
        root.path(),
        &with_nested,
        &replaced_by_file,
        case_folding(),
    )
    .unwrap();
    assert!(!root.path().join("Sub/other.txt").exists());
    assert_eq!(
        fs::read(root.path().join("Sub/nested/.git/HEAD")).unwrap(),
        b"nested-head\n"
    );
    assert_eq!(fs::read(root.path().join("sibling.txt")).unwrap(), b"v2");

    materialize_tree_diff(
        &store,
        root.path(),
        &with_nested,
        &replaced_by_symlink,
        case_folding(),
    )
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("Sub/nested/.git/HEAD")).unwrap(),
        b"nested-head\n"
    );
    assert_eq!(fs::read(root.path().join("sibling.txt")).unwrap(), b"v3");

    materialize_tree_diff(
        &store,
        root.path(),
        &with_nested,
        &replaced_by_dir,
        case_folding(),
    )
    .unwrap();
    assert_eq!(
        fs::read(root.path().join("Sub/nested/.git/HEAD")).unwrap(),
        b"nested-head\n"
    );
    assert_eq!(fs::read(root.path().join("sibling.txt")).unwrap(), b"v4");

    // Normalization-folded nested submodule: `cafe\u{301}/nested` -> `caf\u{e9}` (File).
    let nfd_nested = "cafe\u{301}/nested".as_bytes();
    let nfd_other = "cafe\u{301}/other.txt".as_bytes();
    let nfc_file = "caf\u{e9}".as_bytes();
    let norm_with_nested = tree_from_entries(
        &store,
        &[
            (nfd_nested, sub),
            (nfd_other, file_entry(&store, b"drop")),
            (b"ok.txt", file_entry(&store, b"1")),
        ],
    );
    let norm_to_file = tree_from_entries(
        &store,
        &[
            (nfc_file, file_entry(&store, b"clobber")),
            (b"ok.txt", file_entry(&store, b"2")),
        ],
    );
    let norm_plan = plan_tree_diff(
        &store,
        &norm_with_nested,
        &norm_to_file,
        canonical_folding(),
    )
    .unwrap();
    assert!(norm_plan
        .writes
        .iter()
        .all(|(p, _)| p.as_slice() != nfc_file));
}

#[test]
fn same_tree_clash_gives_submodules_and_nested_submodules_precedence() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let empty = empty_tree(&store);
    let sub = submodule_entry(&store, 0x24);

    // `SUB` (0x53 0x55 0x42) precedes `Sub` (0x53 0x75 0x62) in raw byte order,
    // but `Sub` is a submodule and must win the clash under case folding.
    let same_tree_direct = tree_from_entries(
        &store,
        &[
            (b"SUB", file_entry(&store, b"must-not-write")),
            (b"Sub", sub.clone()),
            (b"ok.txt", file_entry(&store, b"hello")),
        ],
    );

    let full_plan = plan_tree_full(&store, &same_tree_direct, case_folding()).unwrap();
    assert_eq!(
        full_plan
            .iter()
            .map(|(p, _)| p.as_slice())
            .collect::<Vec<_>>(),
        vec![b"ok.txt".as_slice()],
        "SUB file must lose same-tree clash to Sub submodule in plan_tree_full"
    );

    let diff_plan = plan_tree_diff(&store, &empty, &same_tree_direct, case_folding()).unwrap();
    assert_eq!(
        diff_plan
            .writes
            .iter()
            .map(|(p, _)| p.as_slice())
            .collect::<Vec<_>>(),
        vec![b"ok.txt".as_slice()],
        "SUB file must lose same-tree clash to Sub submodule in plan_tree_diff"
    );

    let root = make_temp_dir("same-tree-direct-sub");
    fs::create_dir_all(root.path().join("Sub/.git")).unwrap();
    fs::write(root.path().join("Sub/.git/HEAD"), b"keep-sub\n").unwrap();

    materialize_tree_full(&store, root.path(), &same_tree_direct, case_folding()).unwrap();
    assert!(!root.path().join("SUB").is_file());
    assert_eq!(
        fs::read(root.path().join("Sub/.git/HEAD")).unwrap(),
        b"keep-sub\n"
    );
    assert_eq!(fs::read(root.path().join("ok.txt")).unwrap(), b"hello");

    // Transition from `SUB` (Submodule) + `Sub` (File) -> `Sub` (File) must not
    // promote `Sub` over the `SUB` submodule checkout.
    let from_clash_sub = tree_from_entries(
        &store,
        &[
            (b"SUB", sub.clone()),
            (b"Sub", file_entry(&store, b"loser-file")),
            (b"ok.txt", file_entry(&store, b"v1")),
        ],
    );
    let to_only_file = tree_from_entries(
        &store,
        &[
            (b"Sub", file_entry(&store, b"loser-file")),
            (b"ok.txt", file_entry(&store, b"v2")),
        ],
    );
    let promo_plan =
        plan_tree_diff(&store, &from_clash_sub, &to_only_file, case_folding()).unwrap();
    assert!(
        promo_plan.writes.iter().all(|(p, _)| p != b"Sub"),
        "Sub file must not be promoted over SUB submodule"
    );

    // Directory containing a nested submodule (`Sub/nested`) beats colliding file `SUB`.
    let same_tree_nested = tree_from_entries(
        &store,
        &[
            (b"SUB", file_entry(&store, b"must-not-write")),
            (b"Sub/nested", sub.clone()),
            (b"Sub/file.txt", file_entry(&store, b"inside")),
        ],
    );
    let nested_plan = plan_tree_full(&store, &same_tree_nested, case_folding()).unwrap();
    assert_eq!(
        nested_plan
            .iter()
            .map(|(p, _)| p.as_slice())
            .collect::<Vec<_>>(),
        vec![b"Sub/file.txt".as_slice()],
        "directory containing nested submodule must beat colliding file SUB"
    );

    // Unicode canonical normalization: NFD `cafe\u{301}` (File) precedes NFC
    // `caf\u{e9}` (Submodule) in byte order, but the submodule must win.
    let nfd = "cafe\u{301}".as_bytes();
    let nfc = "caf\u{e9}".as_bytes();
    let norm_clash = tree_from_entries(
        &store,
        &[
            (nfd, file_entry(&store, b"nfd-file")),
            (nfc, sub),
            (b"ok.txt", file_entry(&store, b"ok")),
        ],
    );
    let norm_plan = plan_tree_full(&store, &norm_clash, canonical_folding()).unwrap();
    assert_eq!(
        norm_plan
            .iter()
            .map(|(p, _)| p.as_slice())
            .collect::<Vec<_>>(),
        vec![b"ok.txt".as_slice()]
    );
}

#[test]
fn write_entry_refuses_folded_sibling_and_repo_markers_without_deleting() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let entry = file_entry(&store, b"replacement");
    let empty_prefetch = HashMap::new();

    // 1. Folded spelling mismatch: `Sub/` on disk, `write_entry` called for `sub` with case folding.
    let root_folded = make_temp_dir("write-guard-folded");
    fs::create_dir_all(root_folded.path().join("Sub/.git")).unwrap();
    fs::write(root_folded.path().join("Sub/.git/HEAD"), b"intact\n").unwrap();
    fs::write(root_folded.path().join("Sub/work.txt"), b"untracked").unwrap();

    let mut mat = Materializer::new(root_folded.path(), case_folding()).unwrap();
    let err = mat
        .write_entry(&store, b"sub", &entry, &empty_prefetch)
        .unwrap_err();
    assert!(
        matches!(err, CliError::Bisect(_)),
        "expected CliError::Bisect, got {err:?}"
    );
    assert_eq!(
        fs::read(root_folded.path().join("Sub/.git/HEAD")).unwrap(),
        b"intact\n"
    );
    assert_eq!(
        fs::read(root_folded.path().join("Sub/work.txt")).unwrap(),
        b"untracked"
    );

    // 2. Exact-spelled directory containing a `.git` directory, `.git` file,
    //    nested `inner/.git`, or `.ord` directory must never be recursively deleted.
    for (label, marker_rel, is_dir) in [
        ("git-dir", "target/.git", true),
        ("git-file", "target/.git", false),
        ("nested-git", "target/inner/.git", true),
        ("ord-dir", "target/.ord", true),
    ] {
        let root = make_temp_dir(label);
        fs::create_dir_all(root.path().join("target/inner")).unwrap();
        fs::write(root.path().join("target/a_first.txt"), b"keep-me").unwrap();
        if is_dir {
            fs::create_dir_all(root.path().join(marker_rel)).unwrap();
            fs::write(root.path().join(marker_rel).join("HEAD"), b"marker").unwrap();
        } else {
            fs::write(root.path().join(marker_rel), b"gitdir: ../.git/modules/t\n").unwrap();
        }

        let mut mat = Materializer::new(root.path(), NameFolding::default()).unwrap();
        let err = mat
            .write_entry(&store, b"target", &entry, &empty_prefetch)
            .unwrap_err();
        assert!(
            matches!(err, CliError::Bisect(_)),
            "{label}: expected CliError::Bisect, got {err:?}"
        );
        // No partial deletion: sibling file and marker remain completely intact.
        assert_eq!(
            fs::read(root.path().join("target/a_first.txt")).unwrap(),
            b"keep-me",
            "{label}: sibling file must not be partially deleted"
        );
        assert!(
            root.path().join(marker_rel).exists(),
            "{label}: marker must remain intact"
        );

        // Path-based fallback/non-Unix marker scanner also detects it.
        assert!(
            dir_tree_contains_repo_marker_path(&root.path().join("target")).unwrap(),
            "{label}: path-based marker scan must detect marker"
        );
    }

    // 3. Path-based marker scanner does NOT follow symlinks to outside `.git` directories.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let outside = make_temp_dir("marker-outside");
        fs::create_dir_all(outside.path().join(".git")).unwrap();

        let clean = make_temp_dir("marker-clean");
        fs::create_dir_all(clean.path().join("dir")).unwrap();
        symlink(outside.path(), clean.path().join("dir/link_out")).unwrap();

        assert!(
            !dir_tree_contains_repo_marker_path(&clean.path().join("dir")).unwrap(),
            "marker scan must not follow symlinks outside the directory tree"
        );
    }
}

#[test]
fn folded_listing_index_detects_siblings_and_prunes_empty_buckets_on_removal() {
    let store = MemoryStore::new(HashAlgorithm::Sha384);
    let root = make_temp_dir("folded-listing-index");
    fs::write(root.path().join("Alpha.txt"), b"upper").unwrap();
    fs::write(root.path().join("caf\u{e9}.txt"), b"nfc").unwrap();

    // Case-folding sibling detection, exact-spelling lookup, and stale-bucket pruning.
    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    assert!(mat
        .ensure_listing(b"")
        .unwrap()
        .unwrap()
        .contains_exact(case_folding(), b"Alpha.txt"));
    assert!(mat
        .ensure_listing(b"missing/deep")
        .unwrap()
        .unwrap()
        .is_empty());
    assert!(mat.exact_spelling_exists(b"Alpha.txt").unwrap());
    assert!(!mat.exact_spelling_exists(b"alpha.txt").unwrap());
    assert!(mat.folded_sibling_exists(b"alpha.txt").unwrap());
    assert!(mat.folded_sibling_exists(b"ALPHA.TXT").unwrap());
    assert!(!mat.folded_sibling_exists(b"beta.txt").unwrap());

    // Writing a differently-cased sibling while Alpha.txt is present must be rejected.
    let entry = file_entry(&store, b"lower");
    let empty_prefetch = HashMap::new();
    let err = mat
        .write_entry(&store, b"alpha.txt", &entry, &empty_prefetch)
        .unwrap_err();
    assert!(
        matches!(err, CliError::Bisect(_)),
        "expected folded sibling rejection, got {err:?}"
    );

    // Removing the only exact spelling must drop the folded bucket key so a
    // differently-cased creation succeeds without reporting a stale collision.
    mat.remove_removed_path(b"Alpha.txt").unwrap();
    assert!(!mat.exact_spelling_exists(b"Alpha.txt").unwrap());
    assert!(!mat.folded_sibling_exists(b"alpha.txt").unwrap());
    assert!(!mat.folded_sibling_exists(b"ALPHA.TXT").unwrap());

    mat.write_entry(&store, b"alpha.txt", &entry, &empty_prefetch)
        .unwrap();
    assert!(mat.exact_spelling_exists(b"alpha.txt").unwrap());
    assert!(!mat.exact_spelling_exists(b"Alpha.txt").unwrap());
    assert!(mat.folded_sibling_exists(b"Alpha.txt").unwrap());
    assert_eq!(fs::read(root.path().join("alpha.txt")).unwrap(), b"lower");

    // Normalization-folding sibling detection and removal-then-recreate.
    let nfd = "cafe\u{301}.txt".as_bytes();
    let nfc = "caf\u{e9}.txt".as_bytes();
    let mut norm_mat = Materializer::new(root.path(), canonical_folding()).unwrap();
    assert!(norm_mat.exact_spelling_exists(nfc).unwrap());
    assert!(!norm_mat.exact_spelling_exists(nfd).unwrap());
    assert!(norm_mat.folded_sibling_exists(nfd).unwrap());

    norm_mat.remove_removed_path(nfc).unwrap();
    assert!(!norm_mat.folded_sibling_exists(nfd).unwrap());
    let nfd_entry = file_entry(&store, b"nfd");
    norm_mat
        .write_entry(&store, nfd, &nfd_entry, &empty_prefetch)
        .unwrap();
    assert!(norm_mat.exact_spelling_exists(nfd).unwrap());
    assert!(!norm_mat.exact_spelling_exists(nfc).unwrap());
    assert!(norm_mat.folded_sibling_exists(nfc).unwrap());
}

#[test]
fn folded_listing_index_distinguishes_coexisting_case_variants() {
    let root = make_temp_dir("coexisting-case-variants");
    let upper = root.path().join("Mix.txt");
    let lower = root.path().join("mix.txt");
    fs::write(&upper, b"upper").unwrap();
    // Skip coexisting-variant assertions on case-insensitive host filesystems
    // where creating `mix.txt` aliases `Mix.txt`.
    if fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&lower)
        .is_err()
    {
        return;
    }
    fs::write(&lower, b"lower").unwrap();

    let mut mat = Materializer::new(root.path(), case_folding()).unwrap();
    assert!(mat.exact_spelling_exists(b"Mix.txt").unwrap());
    assert!(mat.exact_spelling_exists(b"mix.txt").unwrap());
    assert!(!mat.exact_spelling_exists(b"MIX.txt").unwrap());
    assert!(mat.folded_sibling_exists(b"MIX.txt").unwrap());

    // Removing one variant must keep the other exact spelling and folded bucket intact.
    mat.remove_removed_path(b"Mix.txt").unwrap();
    assert!(!mat.exact_spelling_exists(b"Mix.txt").unwrap());
    assert!(mat.exact_spelling_exists(b"mix.txt").unwrap());
    assert!(mat.folded_sibling_exists(b"Mix.txt").unwrap());
    assert!(mat.folded_sibling_exists(b"MIX.txt").unwrap());

    // Removing the last remaining variant empties and removes the folded bucket.
    mat.remove_removed_path(b"mix.txt").unwrap();
    assert!(!mat.exact_spelling_exists(b"mix.txt").unwrap());
    assert!(!mat.folded_sibling_exists(b"Mix.txt").unwrap());
    assert!(!mat.folded_sibling_exists(b"MIX.txt").unwrap());
}
