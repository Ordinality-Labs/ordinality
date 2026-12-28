//! Integration tests for `ord stash show` and `ord stash` ANSI styling parity.

use std::fs;

use pqvcs_cli_test_support::git::ok_ord_in_process;
use pqvcs_cli_test_support::{inspect, stderr, stdout, OrdHarness};

use crate::cli_json::assert_valid_envelope;

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == 0x1b && i + 1 < bytes.len() && bytes[i + 1] == b'[' {
            i += 2;
            while i < bytes.len() && !(0x40..=0x7e).contains(&bytes[i]) {
                i += 1;
            }
            if i < bytes.len() {
                i += 1;
            }
        } else {
            let ch = s[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
        }
    }
    out
}

#[test]
fn stash_show_patch_stat_json_and_styling_parity() {
    let ord = OrdHarness::shared("stash-show-style");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("a.txt"), b"line 1\nline 2\nline 3\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Empty stash list emits dim hint when colored and plain text when uncolored.
    let empty_plain = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "stash", "list"],
    ));
    let empty_color = stdout(&ok_ord_in_process(
        &ord,
        &["--color=always", "stash", "list"],
    ));
    assert_eq!(empty_plain, "no stashes\n");
    assert!(empty_color.contains('\x1b'));
    assert_eq!(strip_ansi(&empty_color), empty_plain);

    // Push two stashes.
    fs::write(ord.work().join("a.txt"), b"line 1\nline 2 old\nline 3\n").unwrap();
    let push_plain = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "stash", "push", "-m", "first stash"],
    ));
    assert!(push_plain.contains("stashed "), "{push_plain}");

    fs::write(ord.work().join("a.txt"), b"line 1\nline 2 new\nline 3\n").unwrap();
    fs::write(ord.work().join("extra.txt"), b"extra\n").unwrap();
    let push_quiet = stdout(&ok_ord_in_process(
        &ord,
        &["--quiet", "stash", "push", "-m", "second stash"],
    ));
    assert!(push_quiet.is_empty(), "quiet push stdout={push_quiet}");

    // Stash list renders timestamps, file counts, and colored == plain after stripping ANSI.
    let list_plain = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "--time=utc", "stash", "list"],
    ));
    let list_color = stdout(&ok_ord_in_process(
        &ord,
        &["--color=always", "--time=utc", "stash", "list"],
    ));
    assert!(list_color.contains('\x1b'));
    assert!(!list_plain.contains('\x1b'));
    assert_eq!(strip_ansi(&list_color), list_plain);
    assert!(list_plain.contains("2 files"), "{list_plain}");
    assert!(list_plain.contains("1 file"), "{list_plain}");

    // `ord stash show` (default stash@{0}) patch, --stat, -U 1, and --json under LockMode::Read.
    let ops_before = inspect(&ord, |_, idx| idx.ops().len());
    let show_plain = stdout(&ok_ord_in_process(
        &ord,
        &["--color=never", "--time=utc", "stash", "show"],
    ));
    let show_color = stdout(&ok_ord_in_process(
        &ord,
        &["--color=always", "--time=utc", "stash", "show"],
    ));
    assert!(show_color.contains('\x1b'));
    assert!(!show_plain.contains('\x1b'));
    assert_eq!(strip_ansi(&show_color), show_plain);
    assert!(show_plain.contains("Stash:    stash@{0}"), "{show_plain}");
    assert!(
        show_plain.contains("Message:  second stash"),
        "{show_plain}"
    );
    assert!(show_plain.contains("+line 2 new"), "{show_plain}");
    assert!(show_plain.contains("extra.txt"), "{show_plain}");

    // Older stash by index `1` with --stat and -U 1.
    let stat_plain = stdout(&ok_ord_in_process(
        &ord,
        &[
            "--color=never",
            "--time=utc",
            "stash",
            "show",
            "1",
            "--stat",
        ],
    ));
    let stat_color = stdout(&ok_ord_in_process(
        &ord,
        &[
            "--color=always",
            "--time=utc",
            "stash",
            "show",
            "1",
            "--stat",
        ],
    ));
    assert!(stat_color.contains('\x1b'));
    assert_eq!(strip_ansi(&stat_color), stat_plain);
    assert!(stat_plain.contains("Stash:    stash@{1}"), "{stat_plain}");
    assert!(stat_plain.contains("Message:  first stash"), "{stat_plain}");
    assert!(stat_plain.contains("a.txt"), "{stat_plain}");

    let json_show = stdout(&ok_ord_in_process(
        &ord,
        &["stash", "show", "stash@{0}", "-U", "1", "--json"],
    ));
    assert!(
        json_show.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_show}"
    );
    assert!(
        json_show.contains("\"command\":\"stash show\""),
        "{json_show}"
    );
    assert!(json_show.contains("\"name\":\"stash@{0}\""), "{json_show}");
    assert!(json_show.contains("\"files\":["), "{json_show}");
    assert!(json_show.contains("\"summary\":{"), "{json_show}");

    // Read-only guarantee: no new ops recorded and working copy untouched.
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_before);
    assert_eq!(
        fs::read(ord.work().join("a.txt")).unwrap(),
        b"line 1\nline 2\nline 3\n"
    );
    assert!(!ord.work().join("extra.txt").exists());
}

#[test]
fn stash_subcommands_emit_json_envelopes() {
    let ord = OrdHarness::shared("json-stash-all");
    ok_ord_in_process(&ord, &["init", "--no-git"]);
    fs::write(ord.work().join("a.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    let stash_ok = |sub: &str, extra: &str, needle: &str| {
        let line = format!("stash {sub} {extra} --json");
        let out = ord.run_in_process(line.split_whitespace());
        assert_eq!(out.status.code(), Some(0), "{line}: {}", stderr(&out));
        assert!(out.stderr.is_empty(), "{line}: {}", stderr(&out));
        let text = stdout(&out);
        assert_valid_envelope(&text, &format!("stash {sub}"), true);
        assert!(text.contains(needle), "missing {needle} in {text}");
    };

    fs::write(ord.work().join("a.txt"), b"wip\n").unwrap();
    for (sub, extra, needle) in [
        ("push", "-m wip --dry-run", "\"dry_run\":true"),
        ("push", "-m wip", "\"dry_run\":false"),
        ("apply", "--dry-run", "\"dry_run\":true"),
        ("apply", "", "\"dropped\":false"),
    ] {
        stash_ok(sub, extra, needle);
    }
    ok_ord_in_process(&ord, &["restore", "a.txt"]);
    for (sub, extra, needle) in [
        ("pop", "--dry-run", "\"would_drop\":true"),
        ("pop", "", "\"dropped\":true"),
        ("clear", "", "\"cleared\":0"),
    ] {
        stash_ok(sub, extra, needle);
    }

    fs::write(ord.work().join("a.txt"), b"wip2\n").unwrap();
    stash_ok("push", "", "\"dry_run\":false");
    stash_ok("drop", "--dry-run", "\"dropped\":false");
    stash_ok("drop", "", "\"dropped\":true");

    fs::write(ord.work().join("a.txt"), b"wip3\n").unwrap();
    stash_ok("push", "", "\"dry_run\":false");
    stash_ok("clear", "--dry-run", "\"cleared\":1");
    stash_ok("clear", "", "\"cleared\":1");

    for (sub, extra, needle) in [
        ("drop", "", "\"ok\":false"),
        ("push", "--patch", "\"kind\":\"interactive_required\""),
    ] {
        let line = format!("stash {sub} {extra} --json");
        let out = ord.run_in_process(line.split_whitespace());
        assert_eq!(out.status.code(), Some(1), "{line}: {}", stderr(&out));
        assert!(out.stdout.is_empty(), "{line}: {}", stdout(&out));
        let err = stderr(&out);
        assert_valid_envelope(&err, &format!("stash {sub}"), false);
        assert!(err.contains(needle), "missing {needle} in {err}");
    }
}
