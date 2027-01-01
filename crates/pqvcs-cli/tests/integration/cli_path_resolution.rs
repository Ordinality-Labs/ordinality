//! Integration tests for unified repository path resolution and user-facing
//! path diagnostics across daily CLI commands.

use crate::in_process_runner::OrdHarnessInProcessExt;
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
    let ord = OrdHarness::shared("unnorm-abs-paths");
    init_repo(&ord);
    write_work(&ord, "src/main.rs", b"fn main() { println!(\"v1\"); }\n");
    write_work(&ord, "other.txt", b"unrelated\n");

    let work = ord.work();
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
    ok(ord.run_in_process(["save", "-m", "initial", unnorm_str]));

    // `ord log`, `ord who`, `ord show`, `ord file show`, `ord file list` all accept it.
    let log_out = ok(ord.run_in_process(["log", unnorm_str]));
    assert!(
        String::from_utf8_lossy(&log_out.stdout).contains("initial"),
        "expected commit in log output: {}",
        String::from_utf8_lossy(&log_out.stdout)
    );
    let who_out = ok(ord.run_in_process(["who", unnorm_str]));
    assert!(
        !who_out.stdout.is_empty(),
        "expected history output from ord who"
    );
    let show_out = ok(ord.run_in_process(["show", "@-", unnorm_str]));
    assert!(
        String::from_utf8_lossy(&show_out.stdout).contains("src/main.rs"),
        "expected src/main.rs in show output: {}",
        String::from_utf8_lossy(&show_out.stdout)
    );
    let file_show = ok(ord.run_in_process(["file", "show", "-r", "@-", unnorm_str]));
    assert_eq!(file_show.stdout, b"fn main() { println!(\"v1\"); }\n");
    let file_list = ok(ord.run_in_process(["file", "list", "-r", "@-", unnorm_str]));
    assert_eq!(
        String::from_utf8_lossy(&file_list.stdout).trim(),
        "src/main.rs"
    );

    // Modify the file, then inspect with `ord diff` and revert with `ord restore`.
    write_work(&ord, "src/main.rs", b"fn main() { println!(\"v2\"); }\n");
    let diff_out = ok(ord.run_in_process(["diff", unnorm_str]));
    assert!(
        String::from_utf8_lossy(&diff_out.stdout).contains("v2"),
        "expected modified line in diff output: {}",
        String::from_utf8_lossy(&diff_out.stdout)
    );
    ok(ord.run_in_process(["restore", unnorm_str]));
    assert_eq!(
        std::fs::read(work.join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );
}

#[test]
fn out_of_repo_and_invalid_paths_emit_user_diagnostic_without_bug_hint() {
    let ord = OrdHarness::shared("path-diagnostics");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"one\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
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
        let out = ord.run_in_process(args.iter().copied());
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
            let out = ord.run_in_process(args.iter().copied());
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

#[cfg(unix)]
#[test]
fn symlinked_ancestor_paths_work_across_daily_commands() {
    use std::os::unix::fs::symlink;

    let ord = OrdHarness::shared("symlink-ancestor-paths");
    init_repo(&ord);
    write_work(&ord, "src/main.rs", b"fn main() { println!(\"v1\"); }\n");
    write_work(&ord, "other.txt", b"unrelated\n");

    let work = ord.work();
    let real_parent = work.parent().unwrap();
    let link_parent = real_parent.join("sym-ancestor");
    symlink(real_parent, &link_parent).unwrap();
    let sym_work = link_parent.join(work.file_name().unwrap());
    let sym_main = sym_work.join("src").join("main.rs");
    let sym_main_str = sym_main.to_str().unwrap();

    // `ord save` accepts an existing nested path through a symlinked ancestor.
    ok(ord.run_in_process(["save", "-m", "initial", sym_main_str]));

    // `ord log`, `ord who`, `ord show`, `ord file show`, and `ord file list` all accept it.
    let log_out = ok(ord.run_in_process(["log", sym_main_str]));
    assert!(
        String::from_utf8_lossy(&log_out.stdout).contains("initial"),
        "expected commit in log output: {}",
        String::from_utf8_lossy(&log_out.stdout)
    );
    let who_out = ok(ord.run_in_process(["who", sym_main_str]));
    assert!(
        !who_out.stdout.is_empty(),
        "expected history output from ord who"
    );
    let show_out = ok(ord.run_in_process(["show", "@-", sym_main_str]));
    assert!(
        String::from_utf8_lossy(&show_out.stdout).contains("src/main.rs"),
        "expected src/main.rs in show output: {}",
        String::from_utf8_lossy(&show_out.stdout)
    );
    let file_show = ok(ord.run_in_process(["file", "show", "-r", "@-", sym_main_str]));
    assert_eq!(file_show.stdout, b"fn main() { println!(\"v1\"); }\n");
    let file_list = ok(ord.run_in_process(["file", "list", "-r", "@-", sym_main_str]));
    assert_eq!(
        String::from_utf8_lossy(&file_list.stdout).trim(),
        "src/main.rs"
    );

    // Modify the file, then inspect with `ord diff`, shelve, and restore via symlinked ancestor.
    write_work(&ord, "src/main.rs", b"fn main() { println!(\"v2\"); }\n");
    let diff_out = ok(ord.run_in_process(["diff", sym_main_str]));
    assert!(
        String::from_utf8_lossy(&diff_out.stdout).contains("v2"),
        "expected modified line in diff output: {}",
        String::from_utf8_lossy(&diff_out.stdout)
    );
    ok(ord.run_in_process(["shelve", "push", "sym-shelf", sym_main_str]));
    assert_eq!(
        std::fs::read(work.join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );

    // Delete the file on disk and verify `ord log`, `ord file show -r @-`, and `ord restore`
    // work for a missing target through the symlinked ancestor.
    std::fs::remove_file(work.join("src/main.rs")).unwrap();
    let deleted_log = ok(ord.run_in_process(["log", sym_main_str]));
    assert!(
        String::from_utf8_lossy(&deleted_log.stdout).contains("initial"),
        "expected commit in log output for deleted file: {}",
        String::from_utf8_lossy(&deleted_log.stdout)
    );
    let deleted_file_show = ok(ord.run_in_process(["file", "show", "-r", "@-", sym_main_str]));
    assert_eq!(
        deleted_file_show.stdout,
        b"fn main() { println!(\"v1\"); }\n"
    );
    ok(ord.run_in_process(["restore", sym_main_str]));
    assert_eq!(
        std::fs::read(work.join("src/main.rs")).unwrap(),
        b"fn main() { println!(\"v1\"); }\n"
    );

    // `ord resolve --mark-resolved` accepts the symlinked ancestor path (no conflict error, not
    // an OutsideRepository error).
    let resolve_out = ord.run_in_process(["resolve", "--mark-resolved", sym_main_str]);
    let resolve_stderr = String::from_utf8_lossy(&resolve_out.stderr);
    assert!(
        !resolve_stderr.contains("outside the repository"),
        "resolve must not reject symlinked-ancestor repo path: {resolve_stderr}"
    );

    // Outside path through the symlinked ancestor is still rejected as outside the repository.
    let outside_via_link = link_parent.join("outside.txt");
    let outside_str = outside_via_link.to_str().unwrap();
    for args in [
        vec!["save", "-m", "bad", outside_str],
        vec!["diff", outside_str],
        vec!["log", outside_str],
        vec!["restore", outside_str],
        vec!["file", "show", outside_str],
    ] {
        let out = ord.run_in_process(args.iter().copied());
        assert_user_path_error(&args, &out, "outside the repository");
    }
}
