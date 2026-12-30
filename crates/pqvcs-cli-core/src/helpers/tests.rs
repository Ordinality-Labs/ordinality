#[cfg(not(windows))]
use super::classify_metadata;
#[cfg(windows)]
use super::{classify_metadata_at, strip_windows_verbatim_prefix, PathBuf};
use super::{
    classify_path, dir_usage_no_follow, format_error_line, fs, io, is_real_dir_metadata,
    is_symlink_or_reparse, prefix_eq, read_bounded, remove_dir_tree_no_follow,
    remove_empty_dir_no_follow, remove_non_dir_no_follow, strip_repo_prefix,
    strip_windows_verbatim_wide, FsEntryKind, NameFolding, OsStr, Path, Prefix,
};
use crate::wc::portable::Normalization;

const STRICT: NameFolding = NameFolding {
    case: false,
    normalization: Normalization::None,
};
const CASE_ONLY: NameFolding = NameFolding {
    case: true,
    normalization: Normalization::None,
};

#[test]
fn strip_repo_prefix_fast_path_matches_exact_without_disk() {
    let root = Path::new("/nonexistent/ord-root");
    let target = root.join("sub").join("file.txt");
    assert_eq!(
        strip_repo_prefix(&target, root, STRICT),
        Some(Path::new("sub/file.txt"))
    );
    assert_eq!(strip_repo_prefix(root, root, STRICT), Some(Path::new("")));
    let sibling = Path::new("/nonexistent/ord-root-other/file.txt");
    assert_eq!(strip_repo_prefix(sibling, root, STRICT), None);
    assert_eq!(strip_repo_prefix(sibling, root, CASE_ONLY), None);
}

#[test]
fn read_bounded_handles_empty_exact_limit_over_limit_and_extreme_bounds() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    let empty_path = base.join("empty.bin");
    fs::write(&empty_path, b"").unwrap();
    assert_eq!(read_bounded(&empty_path, 0).unwrap(), b"");
    assert_eq!(read_bounded(&empty_path, 64).unwrap(), b"");

    let exact_path = base.join("exact.bin");
    let payload = vec![b'x'; 256];
    fs::write(&exact_path, &payload).unwrap();
    assert_eq!(read_bounded(&exact_path, 256).unwrap(), payload);
    assert_eq!(read_bounded(&exact_path, u64::MAX).unwrap(), payload);

    let over_err = read_bounded(&exact_path, 255).unwrap_err();
    assert_eq!(over_err.kind(), io::ErrorKind::InvalidData);

    let one_byte_path = base.join("one.bin");
    fs::write(&one_byte_path, b"a").unwrap();
    let zero_max_err = read_bounded(&one_byte_path, 0).unwrap_err();
    assert_eq!(zero_max_err.kind(), io::ErrorKind::InvalidData);
}

#[test]
fn prefix_eq_normalizes_disk_and_unc_verbatim_prefixes() {
    assert!(prefix_eq(Prefix::Disk(b'C'), Prefix::Disk(b'c'), STRICT));
    assert!(prefix_eq(
        Prefix::Disk(b'c'),
        Prefix::VerbatimDisk(b'C'),
        STRICT
    ));
    assert!(prefix_eq(
        Prefix::VerbatimDisk(b'C'),
        Prefix::Disk(b'c'),
        CASE_ONLY
    ));
    assert!(!prefix_eq(
        Prefix::Disk(b'C'),
        Prefix::VerbatimDisk(b'D'),
        CASE_ONLY
    ));

    let srv_lo = OsStr::new("server");
    let srv_hi = OsStr::new("SERVER");
    let shr_lo = OsStr::new("share");
    let shr_hi = OsStr::new("SHARE");
    let other = OsStr::new("other");
    assert!(prefix_eq(
        Prefix::UNC(srv_lo, shr_lo),
        Prefix::VerbatimUNC(srv_hi, shr_hi),
        STRICT
    ));
    assert!(prefix_eq(
        Prefix::VerbatimUNC(srv_hi, shr_lo),
        Prefix::UNC(srv_lo, shr_hi),
        CASE_ONLY
    ));
    assert!(!prefix_eq(
        Prefix::UNC(srv_lo, shr_lo),
        Prefix::VerbatimUNC(srv_lo, other),
        CASE_ONLY
    ));
    assert!(!prefix_eq(
        Prefix::Disk(b'C'),
        Prefix::UNC(srv_lo, shr_lo),
        CASE_ONLY
    ));

    let dev_lo = OsStr::new("pipe");
    let dev_hi = OsStr::new("PIPE");
    assert!(!prefix_eq(
        Prefix::DeviceNS(dev_lo),
        Prefix::DeviceNS(dev_hi),
        STRICT
    ));
    assert!(prefix_eq(
        Prefix::DeviceNS(dev_lo),
        Prefix::DeviceNS(dev_hi),
        CASE_ONLY
    ));
}

#[test]
fn strip_repo_prefix_handles_case_folding_and_rejects_distinct_dirs() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("RepoDir");
    std::fs::create_dir(&repo_root).unwrap();

    let other_case_root = base.join("repodir");
    let other_case_file = other_case_root.join("nested").join("a.txt");
    let same_dir = std::fs::canonicalize(&other_case_root)
        .ok()
        .zip(std::fs::canonicalize(&repo_root).ok())
        .is_some_and(|(a, b)| a == b);
    if same_dir {
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, CASE_ONLY),
            Some(Path::new("nested").join("a.txt").as_path())
        );
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, STRICT),
            None
        );
    } else {
        std::fs::create_dir(&other_case_root).unwrap();
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, CASE_ONLY),
            None
        );
        assert_eq!(
            strip_repo_prefix(&other_case_file, &repo_root, STRICT),
            None
        );
    }

    let sibling = base.join("RepoDir-sibling").join("a.txt");
    assert_eq!(strip_repo_prefix(&sibling, &repo_root, CASE_ONLY), None);
    assert_eq!(strip_repo_prefix(&sibling, &repo_root, STRICT), None);
}

#[cfg(unix)]
#[test]
fn strip_repo_prefix_rejects_symlink_to_other_dir_and_allows_case_alias_symlink() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let repo_root = base.join("RepoLink");
    let other_dir = base.join("OtherDir");
    std::fs::create_dir(&repo_root).unwrap();
    std::fs::create_dir(&other_dir).unwrap();

    let alias_to_other = base.join("repolink");
    // Skip only if the filesystem is case-insensitive and `repolink` already names `RepoLink`.
    if symlink(&other_dir, &alias_to_other).is_ok() {
        let file_in_other = alias_to_other.join("a.txt");
        assert_eq!(
            strip_repo_prefix(&file_in_other, &repo_root, CASE_ONLY),
            None
        );
        assert_eq!(strip_repo_prefix(&file_in_other, &repo_root, STRICT), None);
        std::fs::remove_file(&alias_to_other).unwrap();

        symlink(&repo_root, &alias_to_other).unwrap();
        let file_via_alias = alias_to_other.join("sub").join("a.txt");
        assert_eq!(
            strip_repo_prefix(&file_via_alias, &repo_root, CASE_ONLY),
            Some(Path::new("sub/a.txt"))
        );
        assert_eq!(
            strip_repo_prefix(&file_via_alias, &repo_root, STRICT),
            Some(Path::new("sub/a.txt"))
        );
    }
}

#[cfg(unix)]
#[test]
fn strip_repo_prefix_handles_unicode_normalization_aliases_and_rejects_outside() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let nfc_root = base.join("Caf\u{00e9}Repo");
    let other_dir = base.join("OtherNormDir");
    std::fs::create_dir(&nfc_root).unwrap();
    std::fs::create_dir(&other_dir).unwrap();

    let nfd_alias = base.join("Cafe\u{0301}Repo");
    let nfd_upper_alias = base.join("CAFE\u{0301}REPO");
    if symlink(&nfc_root, &nfd_alias).is_ok() {
        let via_nfd = nfd_alias.join("src").join("lib.rs");
        for norm in [Normalization::Canonical, Normalization::Hfs] {
            let cs = NameFolding {
                case: false,
                normalization: norm,
            };
            let ci = NameFolding {
                case: true,
                normalization: norm,
            };
            assert_eq!(
                strip_repo_prefix(&via_nfd, &nfc_root, cs),
                Some(Path::new("src/lib.rs"))
            );
            assert_eq!(
                strip_repo_prefix(&via_nfd, &nfc_root, ci),
                Some(Path::new("src/lib.rs"))
            );
        }
        assert_eq!(
            strip_repo_prefix(&via_nfd, &nfc_root, STRICT),
            Some(Path::new("src/lib.rs"))
        );
        assert_eq!(
            strip_repo_prefix(&via_nfd, &nfc_root, CASE_ONLY),
            Some(Path::new("src/lib.rs"))
        );
    }
    if symlink(&nfc_root, &nfd_upper_alias).is_ok() {
        let via_upper = nfd_upper_alias.join("src").join("lib.rs");
        for norm in [Normalization::Canonical, Normalization::Hfs] {
            let cs = NameFolding {
                case: false,
                normalization: norm,
            };
            let ci = NameFolding {
                case: true,
                normalization: norm,
            };
            assert_eq!(
                strip_repo_prefix(&via_upper, &nfc_root, cs),
                Some(Path::new("src/lib.rs"))
            );
            assert_eq!(
                strip_repo_prefix(&via_upper, &nfc_root, ci),
                Some(Path::new("src/lib.rs"))
            );
        }
    }
    // Symlink with equivalent NFD name pointing to a different directory is rejected.
    let bad_root = base.join("R\u{00e9}sum\u{00e9}");
    std::fs::create_dir(&bad_root).unwrap();
    let bad_alias = base.join("Re\u{0301}sume\u{0301}");
    if symlink(&other_dir, &bad_alias).is_ok() {
        let file_in_other = bad_alias.join("a.txt");
        let ci = NameFolding {
            case: true,
            normalization: Normalization::Canonical,
        };
        assert_eq!(strip_repo_prefix(&file_in_other, &bad_root, ci), None);
    }
}

#[cfg(unix)]
#[test]
fn strip_repo_prefix_resolves_symlinked_ancestors_and_preserves_trailing_paths() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let real_parent = base.join("private").join("workspace").join("nested");
    let repo_root = real_parent.join("repo");
    let sibling_dir = real_parent.join("sibling");
    std::fs::create_dir_all(repo_root.join("src")).unwrap();
    std::fs::create_dir_all(&sibling_dir).unwrap();
    std::fs::write(repo_root.join("src").join("main.rs"), b"fn main() {}\n").unwrap();
    std::fs::write(sibling_dir.join("secret.txt"), b"outside\n").unwrap();

    // Symlinked ancestor changes both component count and component names
    // (analogous to `/var` -> `/private/var`).
    let link_parent = base.join("v");
    symlink(&real_parent, &link_parent).unwrap();

    // In-repository symlink pointing outside must keep its link name without dereferencing.
    let in_repo_link = repo_root.join("ext_link");
    symlink(&sibling_dir, &in_repo_link).unwrap();

    let via_link_existing = link_parent.join("repo").join("src").join("main.rs");
    let via_link_deleted = link_parent.join("repo").join("deleted").join("gone.rs");
    let via_link_root = link_parent.join("repo");
    let via_link_in_repo_symlink = link_parent.join("repo").join("ext_link");
    let via_link_outside = link_parent.join("sibling").join("secret.txt");

    // Symlinked path against canonical/real repo root, and real path against symlinked repo root.
    for folding in [STRICT, CASE_ONLY] {
        assert_eq!(
            strip_repo_prefix(&via_link_existing, &repo_root, folding),
            Some(Path::new("src/main.rs"))
        );
        assert_eq!(
            strip_repo_prefix(&via_link_deleted, &repo_root, folding),
            Some(Path::new("deleted/gone.rs"))
        );
        assert_eq!(
            strip_repo_prefix(&via_link_root, &repo_root, folding),
            Some(Path::new(""))
        );
        assert_eq!(
            strip_repo_prefix(&via_link_in_repo_symlink, &repo_root, folding),
            Some(Path::new("ext_link"))
        );
        assert_eq!(
            strip_repo_prefix(&via_link_outside, &repo_root, folding),
            None
        );

        let real_existing = repo_root.join("src").join("main.rs");
        let real_deleted = repo_root.join("deleted").join("gone.rs");
        assert_eq!(
            strip_repo_prefix(&real_existing, &via_link_root, folding),
            Some(Path::new("src/main.rs"))
        );
        assert_eq!(
            strip_repo_prefix(&real_deleted, &via_link_root, folding),
            Some(Path::new("deleted/gone.rs"))
        );
    }

    // Symlink pointing directly to a subdirectory inside the repo must not match repo root.
    let link_to_sub = base.join("link_to_src");
    symlink(repo_root.join("src"), &link_to_sub).unwrap();
    assert_eq!(
        strip_repo_prefix(&link_to_sub.join("main.rs"), &repo_root, STRICT),
        None
    );

    // Relative path must not match an absolute repo root.
    assert_eq!(
        strip_repo_prefix(Path::new("repo/src/main.rs"), &repo_root, STRICT),
        None
    );
}

#[cfg(windows)]
#[test]
fn strip_repo_prefix_normalizes_windows_verbatim_and_drive_casing() {
    let f = crate::ops::test_support::fixture();
    let root = f.repo.root();
    let canon = std::fs::canonicalize(root).unwrap();
    let canon_str = canon.to_str().unwrap();
    let plain_str = canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str);
    let plain_root = PathBuf::from(plain_str);
    let verbatim_root = PathBuf::from(format!(r"\\?\{plain_str}"));

    let target_verbatim = verbatim_root.join("dir").join("file.txt");
    assert_eq!(
        strip_repo_prefix(&target_verbatim, &plain_root, STRICT),
        Some(Path::new(r"dir\file.txt"))
    );
    let target_plain = plain_root.join("dir").join("file.txt");
    assert_eq!(
        strip_repo_prefix(&target_plain, &verbatim_root, STRICT),
        Some(Path::new(r"dir\file.txt"))
    );

    let mut chars = plain_str.chars();
    if let Some(drive) = chars.next() {
        let flipped = if drive.is_ascii_uppercase() {
            drive.to_ascii_lowercase()
        } else {
            drive.to_ascii_uppercase()
        };
        let rest: String = chars.collect();
        let flipped_root = PathBuf::from(format!("{flipped}{rest}"));
        let flipped_target = flipped_root.join("dir").join("file.txt");
        assert_eq!(
            strip_repo_prefix(&flipped_target, &plain_root, STRICT),
            Some(Path::new(r"dir\file.txt"))
        );
        let flipped_verbatim = PathBuf::from(format!(r"\\?\{flipped}{rest}")).join("file.txt");
        assert_eq!(
            strip_repo_prefix(&flipped_verbatim, &plain_root, STRICT),
            Some(Path::new("file.txt"))
        );
    }
}

#[test]
fn strip_windows_verbatim_wide_handles_drive_unc_and_unmodified_paths() {
    let strip_str = |s: &str| {
        let wide: Vec<u16> = s.encode_utf16().collect();
        strip_windows_verbatim_wide(&wide).map(|out| String::from_utf16(&out).unwrap())
    };

    // Verbatim drive paths (uppercase, lowercase, forward slash, bare drive).
    assert_eq!(
        strip_str(r"\\?\C:\Users\runner\work\.git\worktrees\wt1"),
        Some(r"C:\Users\runner\work\.git\worktrees\wt1".to_owned())
    );
    assert_eq!(
        strip_str(r"\\?\c:\work\.git"),
        Some(r"c:\work\.git".to_owned())
    );
    assert_eq!(strip_str(r"\\?\D:/work"), Some(r"D:/work".to_owned()));
    assert_eq!(strip_str(r"\\?\C:"), Some(r"C:".to_owned()));

    // Verbatim UNC paths (uppercase and lowercase).
    assert_eq!(
        strip_str(r"\\?\UNC\server\share\repo\.git"),
        Some(r"\\server\share\repo\.git".to_owned())
    );
    assert_eq!(
        strip_str(r"\\?\unc\server\share"),
        Some(r"\\server\share".to_owned())
    );

    // Non-drive, non-UNC verbatim paths must remain untouched.
    assert_eq!(strip_str(r"\\?\Volume{1234-5678}\repo"), None);
    assert_eq!(strip_str(r"\\?\GLOBALROOT\Device\HarddiskVolume1"), None);
    assert_eq!(strip_str(r"\\?\pipe\ord-test"), None);

    // Malformed or short verbatim prefixes must remain untouched.
    assert_eq!(strip_str(r"\\?\"), None);
    assert_eq!(strip_str(r"\\?\C"), None);
    assert_eq!(strip_str(r"\\?\C:foo"), None);
    assert_eq!(strip_str(r"\\?\1:\foo"), None);
    assert_eq!(strip_str(r"\\?\UNC\"), None);

    // Already-normal paths must remain untouched.
    assert_eq!(strip_str(r"C:\Users\runner\work"), None);
    assert_eq!(strip_str(r"\\server\share\repo"), None);
    assert_eq!(strip_str("/tmp/work/.git/worktrees/wt1"), None);

    // Unpaired UTF-16 surrogates are preserved intact.
    let mut wide: Vec<u16> = r"\\?\C:\dir\".encode_utf16().collect();
    wide.push(0xD800);
    let mut expected: Vec<u16> = r"C:\dir\".encode_utf16().collect();
    expected.push(0xD800);
    assert_eq!(strip_windows_verbatim_wide(&wide), Some(expected));
}

#[cfg(windows)]
#[test]
fn strip_windows_verbatim_prefix_simplifies_canonicalized_path() {
    let f = crate::ops::test_support::fixture();
    let canon = std::fs::canonicalize(f.repo.root()).unwrap();
    let simplified = strip_windows_verbatim_prefix(&canon);
    let text = simplified.to_string_lossy();
    assert!(
        !text.starts_with(r"\\?\"),
        "canonicalized path should have verbatim prefix stripped: {text}"
    );
    assert_eq!(std::fs::canonicalize(simplified.as_ref()).unwrap(), canon);
}

#[test]
fn classify_dir_usage_and_remove_tree_handle_real_entries_and_missing_paths() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let tree = base.join("tree");
    let nested = tree.join("sub");
    fs::create_dir_all(&nested).unwrap();
    let file_a = tree.join("a.bin");
    let file_b = nested.join("b.bin");
    fs::write(&file_a, b"hello").unwrap();
    fs::write(&file_b, b"world!").unwrap();

    assert_eq!(classify_path(&tree).unwrap(), Some(FsEntryKind::RealDir));
    assert_eq!(classify_path(&file_a).unwrap(), Some(FsEntryKind::RealFile));
    assert_eq!(classify_path(&base.join("missing")).unwrap(), None);
    assert!(!is_symlink_or_reparse(
        &fs::symlink_metadata(&tree).unwrap()
    ));

    assert_eq!(dir_usage_no_follow(&tree).unwrap(), (11, 2));
    assert_eq!(dir_usage_no_follow(&base.join("missing")).unwrap(), (0, 0));

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 11);
    assert!(!tree.exists());
    assert_eq!(remove_dir_tree_no_follow(&tree).unwrap(), 0);
}

#[cfg(unix)]
#[test]
fn classify_dir_usage_and_remove_tree_do_not_follow_symlinks() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external");
    fs::create_dir_all(&external).unwrap();
    let external_file = external.join("secret.txt");
    fs::write(&external_file, b"do-not-delete").unwrap();

    let tree = base.join("tree");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("local.txt"), b"1234").unwrap();
    let link = tree.join("ext-link");
    symlink(&external, &link).unwrap();

    let link_meta = fs::symlink_metadata(&link).unwrap();
    assert_eq!(classify_metadata(&link_meta), FsEntryKind::Symlink);
    assert!(is_symlink_or_reparse(&link_meta));
    assert!(!is_real_dir_metadata(&link_meta));

    assert_eq!(dir_usage_no_follow(&tree).unwrap(), (4, 1));
    assert_eq!(dir_usage_no_follow(&link).unwrap(), (0, 0));

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 4);
    assert!(!tree.exists());
    assert!(
        external_file.exists(),
        "symlink target must not be deleted by remove_dir_tree_no_follow"
    );
}

#[cfg(windows)]
#[test]
fn classify_dir_usage_and_remove_tree_do_not_follow_windows_junctions() {
    use std::process::Command;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external");
    fs::create_dir_all(&external).unwrap();
    let external_file = external.join("secret.txt");
    fs::write(&external_file, b"do-not-delete").unwrap();

    let tree = base.join("tree");
    fs::create_dir_all(&tree).unwrap();
    fs::write(tree.join("local.txt"), b"1234").unwrap();
    let junction = tree.join("ext-junction");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external)
        .output()
        .unwrap();
    if !output.status.success() {
        return;
    }

    let j_meta = fs::symlink_metadata(&junction).unwrap();
    assert_eq!(
        classify_metadata_at(&junction, &j_meta),
        FsEntryKind::ReparsePoint
    );
    assert_eq!(
        classify_path(&junction).unwrap(),
        Some(FsEntryKind::ReparsePoint)
    );
    assert!(is_symlink_or_reparse(&j_meta));
    assert!(!is_real_dir_metadata(&j_meta));

    assert_eq!(dir_usage_no_follow(&tree).unwrap(), (4, 1));
    assert_eq!(dir_usage_no_follow(&junction).unwrap(), (0, 0));

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 4);
    assert!(!tree.exists());
    assert!(
        external_file.exists(),
        "junction target must not be deleted by remove_dir_tree_no_follow"
    );
}

#[test]
fn remove_dir_tree_no_follow_deletes_readonly_files_and_single_readonly_root() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let tree = base.join("ro-tree");
    let objects = tree.join(".git").join("objects").join("ab");
    let build = tree.join("build");
    fs::create_dir_all(&objects).unwrap();
    fs::create_dir_all(&build).unwrap();

    let git_obj = objects.join("cdef0123");
    let artifact = build.join("out.bin");
    fs::write(&git_obj, b"git-object-bytes").unwrap();
    fs::write(&artifact, b"artifact").unwrap();
    for path in [&git_obj, &artifact] {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    }

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 16 + 8);
    assert!(!tree.exists());

    let single = base.join("single-ro.txt");
    fs::write(&single, b"12345").unwrap();
    let mut perms = fs::metadata(&single).unwrap().permissions();
    perms.set_readonly(true);
    fs::set_permissions(&single, perms).unwrap();

    assert_eq!(remove_dir_tree_no_follow(&single).unwrap(), 5);
    assert!(!single.exists());
}

#[cfg(unix)]
#[test]
fn remove_dir_tree_no_follow_preserves_readonly_external_symlink_targets() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external_dir = base.join("external-ro-dir");
    fs::create_dir_all(&external_dir).unwrap();
    let external_nested = external_dir.join("nested.txt");
    fs::write(&external_nested, b"keep-nested").unwrap();
    let external_file = base.join("external-ro.txt");
    fs::write(&external_file, b"keep-file").unwrap();

    for path in [&external_nested, &external_file] {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    }

    let tree = base.join("tree-with-ro-links");
    fs::create_dir_all(&tree).unwrap();
    let local = tree.join("local-ro.txt");
    fs::write(&local, b"local").unwrap();
    let mut local_perms = fs::metadata(&local).unwrap().permissions();
    local_perms.set_readonly(true);
    fs::set_permissions(&local, local_perms).unwrap();

    symlink(&external_dir, tree.join("dir-link")).unwrap();
    symlink(&external_file, tree.join("file-link")).unwrap();

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 5);
    assert!(!tree.exists());
    assert_eq!(fs::read(&external_nested).unwrap(), b"keep-nested");
    assert_eq!(fs::read(&external_file).unwrap(), b"keep-file");
    assert!(fs::metadata(&external_nested)
        .unwrap()
        .permissions()
        .readonly());
    assert!(fs::metadata(&external_file)
        .unwrap()
        .permissions()
        .readonly());
}

#[cfg(windows)]
#[test]
fn remove_dir_tree_no_follow_clears_windows_readonly_and_preserves_link_targets() {
    use std::process::Command;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    let external_dir = base.join("external-ro-dir");
    fs::create_dir_all(&external_dir).unwrap();
    let external_nested = external_dir.join("secret.txt");
    fs::write(&external_nested, b"do-not-touch").unwrap();
    let external_file = base.join("external-ro-file.txt");
    fs::write(&external_file, b"stay-readonly").unwrap();
    for path in [&external_nested, &external_file, &external_dir] {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    }

    let tree = base.join("ro-win-tree");
    let git_obj_dir = tree.join(".git").join("objects").join("aa");
    let ro_sub = tree.join("readonly-sub");
    fs::create_dir_all(&git_obj_dir).unwrap();
    fs::create_dir_all(&ro_sub).unwrap();

    let git_obj = git_obj_dir.join("bbccdd");
    let inner = ro_sub.join("inner.txt");
    fs::write(&git_obj, b"123456").unwrap();
    fs::write(&inner, b"abcdefg").unwrap();

    let junction = tree.join("ext-junction");
    let mklink = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external_dir)
        .output()
        .unwrap();
    assert!(
        mklink.status.success(),
        "mklink /J failed: {}",
        String::from_utf8_lossy(&mklink.stderr)
    );

    let file_link = tree.join("ext-file-link");
    let _ = std::os::windows::fs::symlink_file(&external_file, &file_link);

    for path in [&git_obj, &inner, &ro_sub, &tree] {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    }

    let removed = remove_dir_tree_no_follow(&tree).unwrap();
    assert_eq!(removed, 6 + 7);
    assert!(!tree.exists());

    assert_eq!(fs::read(&external_nested).unwrap(), b"do-not-touch");
    assert_eq!(fs::read(&external_file).unwrap(), b"stay-readonly");
    assert!(
        fs::metadata(&external_nested)
            .unwrap()
            .permissions()
            .readonly(),
        "external file behind junction must retain FILE_ATTRIBUTE_READONLY"
    );
    assert!(
        fs::metadata(&external_dir)
            .unwrap()
            .permissions()
            .readonly(),
        "external directory behind junction must retain FILE_ATTRIBUTE_READONLY"
    );
    assert!(
        fs::metadata(&external_file)
            .unwrap()
            .permissions()
            .readonly(),
        "external file behind symlink must retain FILE_ATTRIBUTE_READONLY"
    );

    // Clean up external read-only fixtures so Drop cleanup succeeds.
    remove_dir_tree_no_follow(&external_dir).unwrap();
    remove_dir_tree_no_follow(&external_file).unwrap();
}

#[test]
fn remove_non_dir_no_follow_unlinks_files_and_refuses_real_directories() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    let missing = base.join("missing.txt");
    assert_eq!(remove_non_dir_no_follow(&missing).unwrap(), 0);

    let regular = base.join("regular.txt");
    fs::write(&regular, b"hello").unwrap();
    assert_eq!(remove_non_dir_no_follow(&regular).unwrap(), 5);
    assert!(!regular.exists());

    let real_dir = base.join("real-dir");
    fs::create_dir_all(&real_dir).unwrap();
    let inside = real_dir.join("keep.txt");
    fs::write(&inside, b"keep").unwrap();
    let err = remove_non_dir_no_follow(&real_dir).unwrap_err();
    assert!(
        err.to_string()
            .contains("refusing to unlink real directory"),
        "unexpected error: {err}"
    );
    assert!(inside.exists(), "real directory contents must stay intact");
}

#[cfg(unix)]
#[test]
fn remove_non_dir_no_follow_unlinks_dir_symlink_without_touching_target() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external");
    fs::create_dir_all(&external).unwrap();
    let external_file = external.join("secret.txt");
    fs::write(&external_file, b"keep").unwrap();

    let link = base.join("dir-link");
    symlink(&external, &link).unwrap();
    assert_eq!(remove_non_dir_no_follow(&link).unwrap(), 0);
    assert!(fs::symlink_metadata(&link).is_err());
    assert!(
        external_file.exists(),
        "symlink target must not be deleted by remove_non_dir_no_follow"
    );
}

#[cfg(windows)]
#[test]
fn remove_non_dir_no_follow_unlinks_windows_junction_without_touching_target() {
    use std::process::Command;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external-win");
    fs::create_dir_all(&external).unwrap();
    let external_file = external.join("secret.txt");
    fs::write(&external_file, b"keep").unwrap();

    let junction = base.join("dir-junction");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external)
        .output()
        .unwrap();
    if !output.status.success() {
        return;
    }

    assert_eq!(remove_non_dir_no_follow(&junction).unwrap(), 0);
    assert!(fs::symlink_metadata(&junction).is_err());
    assert!(
        external_file.exists(),
        "junction target must not be deleted by remove_non_dir_no_follow"
    );
}

#[test]
fn remove_empty_dir_no_follow_removes_empty_dir_and_rejects_non_empty_or_non_dir() {
    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    let missing = base.join("missing-empty-dir");
    assert_eq!(
        remove_empty_dir_no_follow(&missing).unwrap_err().kind(),
        io::ErrorKind::NotFound
    );

    let empty = base.join("empty-real-dir");
    fs::create_dir_all(&empty).unwrap();
    remove_empty_dir_no_follow(&empty).unwrap();
    assert!(!empty.exists());

    let non_empty = base.join("non-empty-real-dir");
    fs::create_dir_all(&non_empty).unwrap();
    let keep = non_empty.join("keep.txt");
    fs::write(&keep, b"keep").unwrap();
    assert!(remove_empty_dir_no_follow(&non_empty).is_err());
    assert!(keep.exists());

    let regular = base.join("regular-not-dir.txt");
    fs::write(&regular, b"hello").unwrap();
    assert_eq!(
        remove_empty_dir_no_follow(&regular).unwrap_err().kind(),
        io::ErrorKind::NotADirectory
    );
    assert!(regular.exists());
}

#[cfg(unix)]
#[test]
fn remove_empty_dir_no_follow_refuses_dir_symlink_without_touching_target() {
    use std::os::unix::fs::symlink;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();
    let external = base.join("external-empty-dir");
    fs::create_dir_all(&external).unwrap();

    let link = base.join("empty-dir-link");
    symlink(&external, &link).unwrap();
    assert_eq!(
        remove_empty_dir_no_follow(&link).unwrap_err().kind(),
        io::ErrorKind::NotADirectory
    );
    assert!(fs::symlink_metadata(&link).is_ok());
    assert!(external.exists());
}

#[cfg(windows)]
#[test]
fn remove_empty_dir_no_follow_clears_readonly_empty_dir_and_preserves_non_empty_and_junctions() {
    use std::process::Command;

    let f = crate::ops::test_support::fixture();
    let base = f.repo.root();

    let set_readonly = |path: &Path| {
        let mut perms = fs::metadata(path).unwrap().permissions();
        perms.set_readonly(true);
        fs::set_permissions(path, perms).unwrap();
    };

    // 1. Read-only empty real directory is removed.
    let ro_empty = base.join("ro-empty-dir");
    fs::create_dir_all(&ro_empty).unwrap();
    set_readonly(&ro_empty);
    remove_empty_dir_no_follow(&ro_empty).unwrap();
    assert!(!ro_empty.exists());

    // 2. Read-only non-empty real directory is rejected and keeps FILE_ATTRIBUTE_READONLY.
    let ro_non_empty = base.join("ro-non-empty-dir");
    fs::create_dir_all(&ro_non_empty).unwrap();
    let child = ro_non_empty.join("keep.txt");
    fs::write(&child, b"keep").unwrap();
    set_readonly(&ro_non_empty);
    assert_eq!(
        remove_empty_dir_no_follow(&ro_non_empty)
            .unwrap_err()
            .kind(),
        io::ErrorKind::DirectoryNotEmpty
    );
    assert!(child.exists());
    assert!(
        fs::metadata(&ro_non_empty)
            .unwrap()
            .permissions()
            .readonly(),
        "non-empty directory must retain FILE_ATTRIBUTE_READONLY"
    );

    // 3. NTFS directory junction is refused without touching the junction or its target.
    let external = base.join("external-ro-empty-target");
    fs::create_dir_all(&external).unwrap();
    set_readonly(&external);
    let junction = base.join("ro-dir-junction");
    let output = Command::new("cmd")
        .args(["/C", "mklink", "/J"])
        .arg(&junction)
        .arg(&external)
        .output()
        .unwrap();
    if output.status.success() {
        assert_eq!(
            remove_empty_dir_no_follow(&junction).unwrap_err().kind(),
            io::ErrorKind::NotADirectory
        );
        assert!(fs::symlink_metadata(&junction).is_ok());
        assert!(external.exists());
        assert!(
            fs::metadata(&external).unwrap().permissions().readonly(),
            "junction target must retain FILE_ATTRIBUTE_READONLY"
        );
        remove_non_dir_no_follow(&junction).unwrap();
    }

    // Clean up read-only fixtures so Drop cleanup succeeds.
    remove_dir_tree_no_follow(&ro_non_empty).unwrap();
    remove_dir_tree_no_follow(&external).unwrap();
}

fn strip_sgr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            let _ = chars.next();
            for c in chars.by_ref() {
                if ('@'..='~').contains(&c) {
                    break;
                }
            }
        } else {
            out.push(ch);
        }
    }
    out
}

#[test]
fn format_error_line_styles_hint_labels_and_preserves_plain_parity() {
    let msg = "unknown config key 'ui.colr'\nhint: did you mean 'ui.color'? Run 'ord config list' to see supported configuration keys";
    let colored = format_error_line(msg, true);
    let plain = format_error_line(msg, false);
    assert_eq!(
        colored,
        "\x1b[1;31mord:\x1b[0m unknown config key 'ui.colr'\n\x1b[1;36mhint:\x1b[0m did you mean 'ui.color'? Run 'ord config list' to see supported configuration keys"
    );
    assert_eq!(strip_sgr(&colored), plain);
    assert!(!plain.as_bytes().contains(&0x1b));

    let inline = "hint: on first line\nbody mentions hint: inline\nhint:no-space\nhint: styled";
    let colored_inline = format_error_line(inline, true);
    assert_eq!(
        colored_inline,
        "\x1b[1;31mord:\x1b[0m hint: on first line\nbody mentions hint: inline\nhint:no-space\n\x1b[1;36mhint:\x1b[0m styled"
    );
    assert_eq!(strip_sgr(&colored_inline), format_error_line(inline, false));
}
