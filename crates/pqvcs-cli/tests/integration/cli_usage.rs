//! Exit statuses that hold for every build of `ord` (Requirement 18.1): usage
//! errors exit 2, and a command run outside any repository fails with 1.

use crate::common::Sor;

#[test]
fn usage_errors_exit_2() {
    let sor = Sor::new("usage");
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
        let out = sor.run(args);
        assert_eq!(out.status.code(), Some(2), "ord {args:?}");
    }
}

#[test]
fn commands_outside_a_repository_exit_1() {
    let sor = Sor::new("no-repo");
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
        let out = sor.run(args);
        assert_eq!(out.status.code(), Some(1), "ord {args:?}");
        assert!(!out.stderr.is_empty(), "ord {args:?} says why");
    }
    // Nothing was created anywhere.
    for sub in ["work", "device-keys", "sign-keys"] {
        let entries = std::fs::read_dir(sor.dir().join(sub)).unwrap().count();
        assert_eq!(entries, 0, "{sub} stays empty");
    }
}
