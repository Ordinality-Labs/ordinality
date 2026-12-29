use std::fs;
#[cfg(windows)]
use std::io;
use std::path::{Path, PathBuf};

use crate::ops::test_support::TestDir;
use crate::CliError;

use super::{
    check_git_handle_owner, read_validated_git_meta_file, resolve_linked_worktree_gitfile_with,
    validate_owned_real_dir, MAX_GITFILE_BYTES,
};
#[cfg(windows)]
use super::{check_windows_git_owner, resolve_git_dirs, validate_owned_windows_dir};

fn setup_linked_worktree(root: &Path) -> (PathBuf, PathBuf, PathBuf) {
    let primary_git = root.join("primary").join(".git");
    let wt_admin = primary_git.join("worktrees").join("wt1");
    let worktree = root.join("wt1");
    fs::create_dir_all(&wt_admin).unwrap();
    fs::create_dir_all(&worktree).unwrap();

    let dot_git = worktree.join(".git");
    fs::write(&dot_git, format!("gitdir: {}\n", wt_admin.display())).unwrap();
    fs::write(wt_admin.join("commondir"), b"../..\n").unwrap();
    fs::write(wt_admin.join("gitdir"), format!("{}\n", dot_git.display())).unwrap();

    (worktree, wt_admin, primary_git)
}

#[test]
fn read_validated_git_meta_file_opens_once_and_enforces_bounds_and_types() {
    let dir = TestDir::new();
    let valid = dir.0.join("valid");
    fs::write(&valid, "gitdir: /tmp/repo/.git/worktrees/wt1\n").unwrap();

    let mut checked_paths = Vec::new();
    let content = read_validated_git_meta_file(&valid, |path, file, meta| {
        assert!(meta.is_file());
        assert_eq!(file.metadata().unwrap().len(), meta.len());
        checked_paths.push(path.to_path_buf());
        check_git_handle_owner(path, file, meta)
    })
    .unwrap();
    assert_eq!(content, "gitdir: /tmp/repo/.git/worktrees/wt1\n");
    assert_eq!(checked_paths, vec![valid.clone()]);

    // Missing file maps to NotColocatable.
    let err =
        read_validated_git_meta_file(&dir.0.join("missing"), check_git_handle_owner).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    // Oversized file (> MAX_GITFILE_BYTES) maps to NotColocatable.
    let oversized = dir.0.join("oversized");
    fs::write(&oversized, vec![b'a'; (MAX_GITFILE_BYTES as usize) + 1]).unwrap();
    let err = read_validated_git_meta_file(&oversized, check_git_handle_owner).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    // Non-UTF-8 file maps to NotColocatable.
    let bad_utf8 = dir.0.join("bad-utf8");
    fs::write(&bad_utf8, [0xff, 0xfe]).unwrap();
    let err = read_validated_git_meta_file(&bad_utf8, check_git_handle_owner).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    // Directory maps to NotColocatable.
    let subdir = dir.0.join("subdir");
    fs::create_dir(&subdir).unwrap();
    let err = read_validated_git_meta_file(&subdir, check_git_handle_owner).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    // Ownership denial maps to NotColocatable before reading.
    let err = read_validated_git_meta_file(&valid, |_, _, _| {
        Err(CliError::NotColocatable(
            ".git worktree target is not owned by the current user",
        ))
    })
    .unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link = dir.0.join("link");
        symlink(&valid, &link).unwrap();
        let err = read_validated_git_meta_file(&link, check_git_handle_owner).unwrap_err();
        assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

        let fifo = dir.0.join("meta.fifo");
        crate::mkfifo_for_test(&fifo, "600");
        let err = read_validated_git_meta_file(&fifo, check_git_handle_owner).unwrap_err();
        assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");
    }
}

#[test]
fn validate_owned_real_dir_checks_handle_ownership_and_rejects_non_dirs() {
    let dir = TestDir::new();
    let real = dir.0.join("real");
    fs::create_dir(&real).unwrap();

    validate_owned_real_dir(&real, check_git_handle_owner).unwrap();

    let err = validate_owned_real_dir(&dir.0.join("missing"), check_git_handle_owner).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    let file = dir.0.join("file");
    fs::write(&file, b"x").unwrap();
    let err = validate_owned_real_dir(&file, check_git_handle_owner).unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    let err = validate_owned_real_dir(&real, |_, _, _| {
        Err(CliError::NotColocatable(
            ".git worktree target is not owned by the current user",
        ))
    })
    .unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        let link = dir.0.join("dir-link");
        symlink(&real, &link).unwrap();
        let err = validate_owned_real_dir(&link, check_git_handle_owner).unwrap_err();
        assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");
    }
}

#[test]
fn resolve_linked_worktree_gitfile_verifies_ownership_at_every_handle_step() {
    let dir = TestDir::new();
    let (worktree, wt_admin, primary_git) = setup_linked_worktree(&dir.0);
    let dot_git = worktree.join(".git");

    let mut checked = Vec::new();
    let resolved = resolve_linked_worktree_gitfile_with(&worktree, &dot_git, |path, file, meta| {
        checked.push(fs::canonicalize(path).unwrap());
        check_git_handle_owner(path, file, meta)
    })
    .unwrap();
    assert!(resolved.is_linked_worktree);
    assert_eq!(checked.len(), 5);
    assert_eq!(checked[0], fs::canonicalize(&dot_git).unwrap());
    assert_eq!(checked[1], fs::canonicalize(&wt_admin).unwrap());
    assert_eq!(
        checked[2],
        fs::canonicalize(wt_admin.join("commondir")).unwrap()
    );
    assert_eq!(checked[3], fs::canonicalize(&primary_git).unwrap());
    assert_eq!(
        checked[4],
        fs::canonicalize(wt_admin.join("gitdir")).unwrap()
    );

    // Rejecting ownership on any of the 5 handles must fail with NotColocatable.
    for deny_step in 0..5 {
        let mut step = 0usize;
        let err = resolve_linked_worktree_gitfile_with(&worktree, &dot_git, |path, file, meta| {
            let current = step;
            step += 1;
            if current == deny_step {
                return Err(CliError::NotColocatable(
                    ".git worktree target is not owned by the current user",
                ));
            }
            check_git_handle_owner(path, file, meta)
        })
        .unwrap_err();
        assert!(
            matches!(err, CliError::NotColocatable(_)),
            "step {deny_step} should return NotColocatable, got {err:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn windows_foreign_owned_worktree_handles_are_rejected_as_not_colocatable() {
    let dir = TestDir::new();
    let (worktree, wt_admin, primary_git) = setup_linked_worktree(&dir.0);
    let dot_git = worktree.join(".git");

    // Elevated Windows processes can create Administrators-owned entries.
    crate::repo::set_metadata_entries_owner(&wt_admin, &["commondir", "gitdir"]).unwrap();
    crate::repo::set_metadata_entries_owner(&worktree, &[".git"]).unwrap();
    crate::repo::set_metadata_entry_owner(&primary_git).unwrap();

    let resolved = resolve_git_dirs(&worktree).unwrap();
    assert!(resolved.is_linked_worktree);

    // A checker expecting a foreign SID (Everyone, S-1-1-0) must reject every
    // metadata file and directory handle as CliError::NotColocatable.
    let foreign_sid = crate::windows_owner::parse_sid("S-1-1-0").unwrap();
    let foreign_checker = crate::repo::WindowsOwnerChecker::new(foreign_sid);

    let err = resolve_linked_worktree_gitfile_with(&worktree, &dot_git, |path, file, _| {
        check_windows_git_owner(path, file, &foreign_checker)
    })
    .unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    let err = read_validated_git_meta_file(&wt_admin.join("commondir"), |path, file, _| {
        check_windows_git_owner(path, file, &foreign_checker)
    })
    .unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    let err = validate_owned_real_dir(&primary_git, |path, file, _| {
        check_windows_git_owner(path, file, &foreign_checker)
    })
    .unwrap_err();
    assert!(matches!(err, CliError::NotColocatable(_)), "{err:?}");

    // Public Windows handle helpers used by colocate.rs accept owned handles
    // and reject non-directories.
    validate_owned_windows_dir(&primary_git).unwrap();
    let err = validate_owned_windows_dir(&dot_git).unwrap_err();
    assert!(
        matches!(err, CliError::Io { ref source, .. } if source.kind() == io::ErrorKind::InvalidData),
        "{err:?}"
    );
}
