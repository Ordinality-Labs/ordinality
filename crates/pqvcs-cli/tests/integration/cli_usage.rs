//! Exit statuses that hold for every build of `ord` (Requirement 18.1): usage
//! errors exit 2, and a command run outside any repository fails with 1.

use crate::common::OrdHarness;

#[test]
fn usage_errors_exit_2() {
    let ord = OrdHarness::new("usage");
    for args in [
        &[][..],
        &["no-such-command"],
        &["status", "--no-such-flag"],
        &["undo", "--op", "a", "--run", "b"],
        &["undo", "--yes"],
        &["agent", "--hours", "x", "--", "true"],
        &["agent", "--name", "a"],
        &["log", "--ops", "-r", "main"],
        &["log", "--ops", "a.txt"],
        &["log", "--ops", "-p"],
        &["log", "--ops", "--stat"],
        &["diff", "-r", "@", "--from", "@-"],
        &["diff", "--stat", "--name-only"],
        &["who", "-r", "main"],
        &["who", "-n", "1"],
    ] {
        let out = ord.run(args);
        assert_eq!(out.status.code(), Some(2), "ord {args:?}");
    }
}

#[test]
fn commands_outside_a_repository_exit_1() {
    let ord = OrdHarness::new("no-repo");
    for args in [
        &["status"][..],
        &["diff"],
        &["show"],
        &["save", "-m", "x", "--allow-empty"],
        &["restore", "--from", "@-", "a"],
        &["undo"],
        &["undo", "--op", "abcdef"],
        &["undo", "--run", "abcd", "--yes"],
        &["log", "-n", "3", "--ops"],
        &["who", "a"],
        &["verify"],
        &["git", "mapping"],
        &["agent", "--name", "a", "--hours", "2", "--", "true"],
    ] {
        let out = ord.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?} says why");
    }
    // Nothing was created anywhere.
    for sub in ["work", "device-keys", "sign-keys"] {
        let entries = std::fs::read_dir(ord.dir().join(sub)).unwrap().count();
        assert_eq!(entries, 0, "{sub} stays empty");
    }
}

#[test]
fn top_level_and_hosted_help_describe_local_first_preview() {
    let ord = OrdHarness::new("help-copy");

    let top = ord.run(["--help"]);
    assert_eq!(top.status.code(), Some(0));
    let top_stdout = String::from_utf8_lossy(&top.stdout);
    for needle in [
        "Local-first",
        "Git colocation",
        "coding-agent attribution",
        "offline proof verification",
        "no remote server",
        "daemon",
        "local-only",
    ] {
        assert!(
            top_stdout.contains(needle),
            "expected {needle:?} in `ord --help`:\n{top_stdout}"
        );
    }

    let hosted = ord.run(["hosted", "--help"]);
    assert_eq!(hosted.status.code(), Some(0));
    let hosted_stdout = String::from_utf8_lossy(&hosted.stdout);
    for needle in [
        "local-only",
        "local pins",
        "never contact a remote host",
        "no remote server",
    ] {
        assert!(
            hosted_stdout.contains(needle),
            "expected {needle:?} in `ord hosted --help`:\n{hosted_stdout}"
        );
    }
}
