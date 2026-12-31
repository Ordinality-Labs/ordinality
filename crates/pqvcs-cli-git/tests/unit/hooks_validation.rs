use std::fs;
use std::path::Path;

use pqvcs_cli_core::error::CliError;
use pqvcs_cli_git::git::binary::test_support::TestDir;
#[cfg(any(windows, debug_assertions))]
use pqvcs_cli_git::hooks::build_windows_batch_hook_command;
use pqvcs_cli_git::hooks::verify_no_symlink_components;

fn write_hook(path: &Path, unix: &str, windows: &str) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let _ = unix;
        fs::write(path, windows).unwrap();
    }
    #[cfg(not(windows))]
    {
        let _ = windows;
        fs::write(path, unix).unwrap();
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

#[cfg(any(windows, debug_assertions))]
#[test]
fn windows_batch_hook_command_rejects_percent_in_path_and_args() {
    use std::ffi::OsString;

    let valid_hook = Path::new(r"C:\My Repo\.ord\hooks\commit-msg.cmd");
    let valid_args = [
        OsString::from(r"C:\Temp Dir\COMMIT_EDITMSG"),
        OsString::from("a&b"),
    ];
    let cmd = build_windows_batch_hook_command(valid_hook, &valid_args, "commit-msg", "hook")
        .expect("valid batch hook without percent must succeed");
    let args: Vec<String> = cmd
        .get_args()
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    assert_eq!(
        args,
        [
            "/D",
            "/C",
            r#"""C:\My Repo\.ord\hooks\commit-msg.cmd" "C:\Temp Dir\COMMIT_EDITMSG" "a&b"""#
        ]
    );

    for bad_path in [
        r"C:\My %TEMP% Repo\.ord\hooks\commit-msg.cmd",
        r"C:\hooks\100%.bat",
        r"C:\hooks\%COMSPEC%.cmd",
    ] {
        let err =
            build_windows_batch_hook_command(Path::new(bad_path), &[], "commit-msg", "batch-path")
                .unwrap_err();
        assert!(
            matches!(
                err,
                CliError::HookFailed { ref reason, .. }
                    if reason.contains("hook path") && reason.contains("percent")
            ),
            "expected percent rejection for hook path {bad_path:?}, got {err:?}"
        );
    }

    for bad_arg in ["%COMSPEC%", "foo%PATH%bar", "100%", "%1", "safe %VAR% arg"] {
        let err = build_windows_batch_hook_command(
            valid_hook,
            &[OsString::from(bad_arg)],
            "commit-msg",
            "batch-arg",
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                CliError::HookFailed { ref reason, .. }
                    if reason.contains("hook argument") && reason.contains("percent")
            ),
            "expected percent rejection for hook argument {bad_arg:?}, got {err:?}"
        );
    }
}

#[cfg(unix)]
#[test]
fn verify_no_symlink_components_walks_external_and_parent_dir_ancestors() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("hook-external-ancestors");
    // Canonicalize the temp root so macOS OS symlinks such as `/var` -> `/private/var`
    // do not mask the external ancestor symlinks under test.
    let base = fs::canonicalize(dir.path()).unwrap();
    let root = base.join("repo");
    let external = base.join("external");
    let real_target = base.join("real-target");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(external.join("dir").join("sub")).unwrap();
    fs::create_dir_all(real_target.join("sub")).unwrap();

    // 1. Valid multi-level external hook path passes.
    let valid_external = external.join("dir").join("sub").join("pre-commit");
    write_hook(&valid_external, "#!/bin/sh\nexit 0\n", "");
    verify_no_symlink_components(&root, &valid_external, "pre-save", "git pre-commit")
        .expect("valid external hook path should succeed");

    // 2. External path with a symlink two levels above the hook file is refused.
    let target_hook = real_target.join("sub").join("pre-commit");
    write_hook(&target_hook, "#!/bin/sh\nexit 0\n", "");
    symlink(&real_target, external.join("link")).unwrap();
    let external_via_link = external.join("link").join("sub").join("pre-commit");
    let err = verify_no_symlink_components(&root, &external_via_link, "pre-save", "git pre-commit")
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::HookFailed { ref reason, .. }
                if reason.contains("refusing symlink") && reason.contains("link")
        ),
        "expected symlink refusal for external multi-level ancestor, got {err:?}"
    );

    // 3. Path with `..` that traverses an in-repo symlink before climbing back out is refused.
    let in_repo_real = root.join("real");
    fs::create_dir_all(&in_repo_real).unwrap();
    let in_repo_hook = in_repo_real.join("pre-commit");
    write_hook(&in_repo_hook, "#!/bin/sh\nexit 0\n", "");
    symlink(&in_repo_real, root.join("link")).unwrap();
    let in_repo_dotdot = root.join("link").join("..").join("real").join("pre-commit");
    let err = verify_no_symlink_components(&root, &in_repo_dotdot, "pre-save", "git pre-commit")
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::HookFailed { ref reason, .. }
                if reason.contains("refusing symlink") && reason.contains("link")
        ),
        "expected symlink refusal for in-repo `..` path traversing symlink, got {err:?}"
    );

    // 4. External path with `..` traversing a symlink before climbing back out is refused.
    let external_dotdot = external
        .join("link")
        .join("..")
        .join("real-target")
        .join("sub")
        .join("pre-commit");
    let err = verify_no_symlink_components(&root, &external_dotdot, "pre-save", "git pre-commit")
        .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::HookFailed { ref reason, .. }
                if reason.contains("refusing symlink") && reason.contains("link")
        ),
        "expected symlink refusal for external `..` path traversing symlink, got {err:?}"
    );

    // 5. Valid `..` path with no symlinked ancestors succeeds.
    let valid_dotdot = external
        .join("dir")
        .join("..")
        .join("dir")
        .join("sub")
        .join("pre-commit");
    verify_no_symlink_components(&root, &valid_dotdot, "pre-save", "git pre-commit")
        .expect("valid `..` path without symlinks should succeed");
}

#[cfg(unix)]
#[test]
fn verify_no_symlink_components_handles_case_variant_paths() {
    use std::os::unix::fs::symlink;

    let dir = TestDir::new("hook-case-variant");
    let root = dir.path().join("repo");
    let external = dir.path().join("external");
    fs::create_dir_all(root.join("sub")).unwrap();
    fs::create_dir_all(external.join("sub")).unwrap();

    let valid_hook = root.join("sub").join("pre-commit");
    write_hook(&valid_hook, "#!/bin/sh\nexit 0\n", "");

    let target_hook = external.join("sub").join("pre-commit");
    write_hook(&target_hook, "#!/bin/sh\nexit 0\n", "");
    symlink(&external, root.join("link")).unwrap();

    let case_variant_root = dir.path().join("REPO");
    if fs::symlink_metadata(&case_variant_root).is_ok() {
        // Case-insensitive Unix filesystem (e.g. macOS APFS):
        // 1. Valid in-repo hook via case-variant prefix must match `strip_repo_prefix`
        //    and succeed without tripping on OS symlinks above `repo_root` (such as `/var`).
        let valid_case_hook = case_variant_root.join("sub").join("pre-commit");
        verify_no_symlink_components(&root, &valid_case_hook, "pre-save", "git pre-commit")
            .expect("valid case-variant in-repo hook should succeed on case-insensitive FS");

        // 2. Symlinked intermediate directory inside the repo must still be refused.
        let symlink_case_hook = case_variant_root
            .join("link")
            .join("sub")
            .join("pre-commit");
        let err =
            verify_no_symlink_components(&root, &symlink_case_hook, "pre-save", "git pre-commit")
                .unwrap_err();
        assert!(
            matches!(
                err,
                CliError::HookFailed { ref reason, .. }
                    if reason.contains("refusing symlink") && reason.contains("link")
            ),
            "expected symlink refusal for case-variant in-repo path, got {err:?}"
        );
    } else {
        // Case-sensitive Unix filesystem:
        // 1. A case-variant symlink alias `REPO -> repo` still resolves inside
        //    `repo_root` via `strip_repo_prefix` and must refuse `link` inside the repo.
        symlink(&root, &case_variant_root).unwrap();
        let aliased_symlink_hook = case_variant_root
            .join("link")
            .join("sub")
            .join("pre-commit");
        let err = verify_no_symlink_components(
            &root,
            &aliased_symlink_hook,
            "pre-save",
            "git pre-commit",
        )
        .unwrap_err();
        assert!(
            matches!(
                err,
                CliError::HookFailed { ref reason, .. }
                    if reason.contains("refusing symlink") && reason.contains("link")
            ),
            "expected symlink refusal for case-variant aliased repo path, got {err:?}"
        );

        // 2. A distinct case-variant sibling directory `Repo` falls through
        //    `strip_repo_prefix` and must refuse multi-level symlinks via the full walk.
        let distinct_case_dir = dir.path().join("Repo");
        fs::create_dir_all(&distinct_case_dir).unwrap();
        symlink(&external, distinct_case_dir.join("link")).unwrap();
        let distinct_case_hook = distinct_case_dir
            .join("link")
            .join("sub")
            .join("pre-commit");
        let err =
            verify_no_symlink_components(&root, &distinct_case_hook, "pre-save", "git pre-commit")
                .unwrap_err();
        assert!(
            matches!(
                err,
                CliError::HookFailed { ref reason, .. }
                    if reason.contains("refusing symlink") && reason.contains("link")
            ),
            "expected symlink refusal for distinct case-variant dir, got {err:?}"
        );
    }
}

#[cfg(windows)]
#[test]
fn verify_no_symlink_components_walks_external_and_parent_dir_junctions() {
    use std::path::PathBuf;
    use std::process::Command;

    let dir = TestDir::new("hook-win-external-junction");
    // Resolve any OS reparse points / 8.3 short names in %TEMP%, then strip
    // the `\\?\` verbatim prefix so `Path::join("..")` preserves `link\..`
    // instead of lexically popping `link` before `verify_no_symlink_components`
    // inspects the path.
    let canon = fs::canonicalize(dir.path()).unwrap();
    let canon_str = canon.to_str().unwrap();
    let base = PathBuf::from(canon_str.strip_prefix(r"\\?\").unwrap_or(canon_str));
    let root = base.join("repo");
    let external = base.join("external");
    let real_target = base.join("real-target");
    fs::create_dir_all(&root).unwrap();
    fs::create_dir_all(external.join("dir").join("sub")).unwrap();
    fs::create_dir_all(real_target.join("sub")).unwrap();

    let valid_external = external.join("dir").join("sub").join("pre-commit.cmd");
    write_hook(&valid_external, "", "@echo off\r\n");

    let target_hook = real_target.join("sub").join("pre-commit.cmd");
    write_hook(&target_hook, "", "@echo off\r\n");

    let link = external.join("link");
    let status = Command::new("cmd")
        .arg("/C")
        .arg("mklink")
        .arg("/J")
        .arg(&link)
        .arg(&real_target)
        .status()
        .unwrap();
    assert!(status.success(), "mklink /J failed");

    // 1. Valid multi-level external hook path passes.
    verify_no_symlink_components(&root, &valid_external, "pre-save", "git pre-commit")
        .expect("valid external hook path should succeed");

    // 2. External path with junction two levels above the hook file is refused.
    let external_via_junction = link.join("sub").join("pre-commit.cmd");
    let err =
        verify_no_symlink_components(&root, &external_via_junction, "pre-save", "git pre-commit")
            .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::HookFailed { ref reason, .. }
                if reason.contains("refusing symlink") && reason.contains("link")
        ),
        "expected symlink refusal for external junction, got {err:?}"
    );

    // 3. Path with `..` traversing a junction before climbing back out to a real
    //    hook file is refused.
    let dotdot_via_junction = link
        .join("..")
        .join("dir")
        .join("sub")
        .join("pre-commit.cmd");
    let err =
        verify_no_symlink_components(&root, &dotdot_via_junction, "pre-save", "git pre-commit")
            .unwrap_err();
    assert!(
        matches!(
            err,
            CliError::HookFailed { ref reason, .. }
                if reason.contains("refusing symlink") && reason.contains("link")
        ),
        "expected symlink refusal for `..` path traversing junction, got {err:?}"
    );

    // 4. Valid `..` path with no junction ancestors succeeds.
    let valid_dotdot = external
        .join("dir")
        .join("..")
        .join("dir")
        .join("sub")
        .join("pre-commit.cmd");
    verify_no_symlink_components(&root, &valid_dotdot, "pre-save", "git pre-commit")
        .expect("valid `..` path without junctions should succeed");
}
