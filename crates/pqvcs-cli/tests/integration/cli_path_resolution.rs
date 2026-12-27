//! Integration tests for unified repository path resolution and user-facing
//! path diagnostics across daily CLI commands.

use std::path::Path;

use pqvcs_cli_core::error::InvalidPathReason;
use pqvcs_cli_core::tree_path::repo_names;
use pqvcs_cli_core::wc::portable::NameFolding;
use pqvcs_cli_core::CliError;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, ok_output as ok, write_work, OrdHarness,
};

fn assert_user_path_error(args: &[&str], out: &std::process::Output, expected_needle: &str) {
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected exit code 1 for {args:?}, stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains(expected_needle),
        "expected stderr for {args:?} to contain {expected_needle:?}, got: {stderr}"
    );
    assert!(
        stderr.contains("hint:"),
        "expected actionable recovery hint for {args:?}, got: {stderr}"
    );
    assert!(
        !stderr.contains("report a bug"),
        "user path error for {args:?} must not emit bug-report hint, got: {stderr}"
    );
}

#[test]
fn unnormalized_absolute_paths_work_across_daily_commands() {
    let ord = OrdHarness::new("unnorm-abs-paths");
    init_repo(&ord);
    write_work(&ord, "src/main.rs", b"fn main() { println!(\"v1\"); }\n");
    write_work(&ord, "other.txt", b"unrelated\n");

    let work = ord.work();
    // Resolution is lexical, and macOS temp dirs sit behind the `/var` symlink.
    #[cfg(unix)]
    let work = work.canonicalize().unwrap();
    let unnorm_main = work
        .parent()
        .unwrap()
        .join("sibling-unused")
        .join("..")
        .join(work.file_name().unwrap())
        .join("src")
        .join("main.rs");
    let unnorm_str = unnorm_main.to_str().unwrap();

    // `ord save` accepts an unnormalized absolute path inside the repo.
    ok(ord.run(["save", "-m", "initial", unnorm_str]));

    // `ord log`, `ord who`, `ord show`, `ord file show`, `ord file list` all accept it.
    let log_out = ok(ord.run(["log", unnorm_str]));
    assert!(
        String::from_utf8_lossy(&log_out.stdout).contains("initial"),
        "expected commit in log output: {}",
        String::from_utf8_lossy(&log_out.stdout)
    );
    let who_out = ok(ord.run(["who", unnorm_str]));
    assert!(
        !who_out.stdout.is_empty(),
        "expected history output from ord who"
    );
    let show_out = ok(ord.run(["show", "@-", unnorm_str]));
    assert!(
        String::from_utf8_lossy(&show_out.stdout).contains("src/main.rs"),
        "expected src/main.rs in show output: {}",
        String::from_utf8_lossy(&show_out.stdout)
    );
    let file_show = ok(ord.run(["file", "show", "-r", "@-", unnorm_str]));
    assert_eq!(file_show.stdout, b"fn main() { println!(\"v1\"); }\n");
    let file_list = ok(ord.run(["file", "list", "-r", "@-", unnorm_str]));
    assert_eq!(
        String::from_utf8_lossy(&file_list.stdout).trim(),
        "src/main.rs"
    );

    // Modify the file, then inspect with `ord diff` and revert with `ord restore`.
    write_work(&ord, "src/main.rs", b"fn main() { println!(\"v2\"); }\n");
    let diff_out = ok(ord.run(["diff", unnorm_str]));
    assert!(
        String::from_utf8_lossy(&diff_out.stdout).contains("v2"),
        "expected modified line in diff output: {}",
        String::from_utf8_lossy(&diff_out.stdout)
    );
    ok(ord.run(["restore", unnorm_str]));
    assert_eq!(
        std::fs::read(work.join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );
}

#[test]
fn out_of_repo_and_invalid_paths_emit_user_diagnostic_without_bug_hint() {
    let ord = OrdHarness::new("path-diagnostics");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one\n");
    ok(ord.run(["save", "-m", "base"]));
    write_work(&ord, "a.txt", b"two\n");

    // Out-of-repository path rejected consistently across paths_for_repo and repo_names commands.
    let outside_commands: &[&[&str]] = &[
        &["save", "-m", "bad", "../outside.rs"],
        &["diff", "../outside.rs"],
        &["show", "@-", "../outside.rs"],
        &["restore", "../outside.rs"],
        &["shelve", "push", "my-shelf", "../outside.rs"],
        &["resolve", "--mark-resolved", "../outside.rs"],
        &["log", "../outside.rs"],
        &["who", "../outside.rs"],
        &["file", "show", "../outside.rs"],
        &["file", "list", "../outside.rs"],
    ];
    for args in outside_commands {
        let out = ord.run(args.iter().copied());
        assert_user_path_error(args, &out, "outside the repository");
    }

    // Reserved repository names and HFS+ aliases rejected uniformly across both families.
    let invalid_cases: &[(&str, &str)] = &[
        (".ord/config", "tree cannot hold"),
        (".git/HEAD", "tree cannot hold"),
        (".g\u{200c}it/config", "repository directory alias"),
        (".o\u{feff}rd/config", "repository directory alias"),
    ];
    for &(bad_path, needle) in invalid_cases {
        for args in [
            vec!["save", "-m", "bad", bad_path],
            vec!["diff", bad_path],
            vec!["log", bad_path],
            vec!["who", bad_path],
            vec!["file", "show", bad_path],
        ] {
            let out = ord.run(args.iter().copied());
            assert_user_path_error(&args, &out, needle);
        }
    }

    // Direct API check confirms structured InvalidPathReason variants.
    let work = ord.work();
    assert!(matches!(
        repo_names(
            &work,
            &work,
            Path::new("../outside.rs"),
            NameFolding::default()
        ),
        Err(CliError::InvalidPath {
            reason: InvalidPathReason::OutsideRepository,
            ..
        })
    ));
    assert!(matches!(
        repo_names(
            &work,
            &work,
            Path::new(".ord/config"),
            NameFolding::default()
        ),
        Err(CliError::InvalidPath {
            reason: InvalidPathReason::InvalidTreeEntryName,
            ..
        })
    ));
    assert!(matches!(
        repo_names(
            &work,
            &work,
            Path::new(".g\u{200c}it/config"),
            NameFolding::default()
        ),
        Err(CliError::InvalidPath {
            reason: InvalidPathReason::RepositoryAlias,
            ..
        })
    ));
}
