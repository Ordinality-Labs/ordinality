//! Integration tests for `ord tag` (`list`, `set`, `delete`), revset tag
//! resolution, `ord log` tag badges, `ord undo`, `ord verify`, and colocated
//! Git tag sync (lightweight + annotated tags).

use std::fs;
use std::process::Output;

use crate::cli_git_colocate::{git_ok, ok, ord_command};
use crate::common::OrdHarness;

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    ord_command(ord, args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn git_stdout(ord: &OrdHarness, args: &[&str]) -> String {
    String::from_utf8(git_ok(ord, args))
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn standalone_tag_lifecycle_revset_log_undo_and_verify() {
    let ord = OrdHarness::new("tag-standalone");
    ok(ord_command(&ord, &["init", "--no-git"]));

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "release one"]));

    // Invalid tag names are rejected.
    for bad in ["-leading-dash", "a..b", "has space", "bad.lock", "a//b"] {
        let out = run_ord(&ord, &["tag", "set", "--", bad]);
        assert_eq!(out.status.code(), Some(1), "expected {bad} to fail");
        assert!(
            stderr(&out).contains("invalid tag name"),
            "{}",
            stderr(&out)
        );
    }

    // Tagging `@` is refused.
    let at_err = run_ord(&ord, &["tag", "set", "v1.0.0", "-r", "@"]);
    assert_eq!(at_err.status.code(), Some(1));
    assert!(
        stderr(&at_err).contains("working-copy"),
        "{}",
        stderr(&at_err)
    );

    // Default target is `@-`.
    let set_out = ok(ord_command(&ord, &["tag", "set", "v1.0.0"]));
    assert!(
        stdout(&set_out).contains("tagged v1.0.0"),
        "{}",
        stdout(&set_out)
    );

    // Duplicate tag without --force fails.
    let dup = run_ord(&ord, &["tag", "set", "v1.0.0", "-r", "@-"]);
    assert_eq!(dup.status.code(), Some(1));
    assert!(stderr(&dup).contains("already exists"), "{}", stderr(&dup));

    // Save a second revision; tag v1.0.0 must be preserved across saves.
    fs::write(ord.work().join("hello.txt"), b"v2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "release two"]));

    let list_out = ok(ord_command(&ord, &["tag", "list"]));
    let list_text = stdout(&list_out);
    assert!(list_text.contains("v1.0.0"), "{list_text}");
    assert!(list_text.contains("release one"), "{list_text}");

    let json_out = ok(ord_command(&ord, &["tag", "list", "--json"]));
    let json_text = stdout(&json_out);
    assert!(
        json_text.contains("\"schema\":\"ordinality.cli.v1\""),
        "{json_text}"
    );
    assert!(
        json_text.contains("\"command\":\"tag list\""),
        "{json_text}"
    );
    assert!(json_text.contains("\"name\":\"v1.0.0\""), "{json_text}");

    // `ord log` shows tag badge `[v1.0.0]` and resolves `-r v1.0.0` & `tag:v1.0.0`.
    let log_out = ok(ord_command(&ord, &["log"]));
    assert!(
        stdout(&log_out).contains("[v1.0.0]"),
        "{}",
        stdout(&log_out)
    );

    let log_tag = ok(ord_command(&ord, &["log", "-r", "v1.0.0"]));
    assert!(
        stdout(&log_tag).contains("release one"),
        "{}",
        stdout(&log_tag)
    );

    let show_tag = ok(ord_command(
        &ord,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_tag), "v1\n");

    let show_explicit = ok(ord_command(
        &ord,
        &["file", "show", "-r", "tag:v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_explicit), "v1\n");

    // `--force` moves the tag to the newer revision.
    ok(ord_command(
        &ord,
        &["tag", "set", "v1.0.0", "-r", "@-", "--force"],
    ));
    let show_moved = ok(ord_command(
        &ord,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_moved), "v2\n");

    // `ord verify` passes on op_type::TAG and pqvcs/view/v2.
    ok(ord_command(&ord, &["verify"]));

    // `ord undo` reverts the `--force` move back to v1.
    ok(ord_command(&ord, &["undo"]));
    let show_undone = ok(ord_command(
        &ord,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_undone), "v1\n");

    // `ord tag delete` removes the tag; `ord undo` brings it back.
    ok(ord_command(&ord, &["tag", "delete", "v1.0.0"]));
    let empty_list = ok(ord_command(&ord, &["tag", "list"]));
    assert!(
        stdout(&empty_list).trim().is_empty(),
        "{}",
        stdout(&empty_list)
    );

    let del_missing = run_ord(&ord, &["tag", "delete", "v1.0.0"]);
    assert_eq!(del_missing.status.code(), Some(1));

    ok(ord_command(&ord, &["undo"]));
    let restored_list = ok(ord_command(&ord, &["tag", "list"]));
    assert!(
        stdout(&restored_list).contains("v1.0.0"),
        "{}",
        stdout(&restored_list)
    );

    // Final verify passes after all tag + undo operations.
    ok(ord_command(&ord, &["verify"]));
}

#[test]
fn colocated_git_sync_exports_imports_and_preserves_annotated_tags() {
    let ord = OrdHarness::new("tag-colocated-git");
    ok(ord_command(&ord, &["init"]));

    fs::write(ord.work().join("app.txt"), b"one\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "commit one"]));
    let commit_one = git_stdout(&ord, &["rev-parse", "HEAD"]);

    // Create a tag in ord and verify it is exported to Git `refs/tags/v1.0.0`.
    ok(ord_command(&ord, &["tag", "set", "v1.0.0", "-r", "@-"]));
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v1.0.0"]),
        commit_one
    );
    assert_eq!(
        git_stdout(&ord, &["cat-file", "-t", "refs/tags/v1.0.0"]),
        "commit"
    );

    // Create a second commit in Git with both a lightweight tag and an annotated tag.
    fs::write(ord.work().join("app.txt"), b"two\n").unwrap();
    git_ok(&ord, &["add", "app.txt"]);
    git_ok(&ord, &["commit", "-m", "commit two"]);
    let commit_two = git_stdout(&ord, &["rev-parse", "HEAD"]);
    git_ok(&ord, &["tag", "v2.0.0-light"]);
    git_ok(
        &ord,
        &["tag", "-a", "v2.0.0-ann", "-m", "annotated release"],
    );
    let ann_tag_oid = git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0-ann"]);
    assert_ne!(ann_tag_oid, commit_two);
    assert_eq!(
        git_stdout(&ord, &["cat-file", "-t", "refs/tags/v2.0.0-ann"]),
        "tag"
    );

    // Sync imports both lightweight and annotated Git tags.
    ok(ord_command(&ord, &["git", "sync"]));
    let list = stdout(&ok(ord_command(&ord, &["tag", "list"])));
    assert!(list.contains("v1.0.0"), "{list}");
    assert!(list.contains("v2.0.0-light"), "{list}");
    assert!(list.contains("v2.0.0-ann"), "{list}");

    // Both resolve directly in `ord file show` and `ord log -r`.
    assert_eq!(
        stdout(&ok(ord_command(
            &ord,
            &["file", "show", "-r", "v2.0.0-light", "app.txt"]
        ))),
        "two\n"
    );
    assert_eq!(
        stdout(&ok(ord_command(
            &ord,
            &["file", "show", "-r", "v2.0.0-ann", "app.txt"]
        ))),
        "two\n"
    );

    // Subsequent ord save + export MUST NOT overwrite the unchanged annotated tag object.
    fs::write(ord.work().join("app.txt"), b"three\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "commit three"]));
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        ann_tag_oid,
        "annotated Git tag object must remain untouched when target commit is unchanged"
    );
    assert_eq!(
        git_stdout(&ord, &["cat-file", "-t", "refs/tags/v2.0.0-ann"]),
        "tag"
    );

    // Branch/tag collision: create a tag named `main` pointing to commit one,
    // while branch `main` points to commit three.
    ok(ord_command(&ord, &["tag", "set", "main", "-r", "v1.0.0"]));
    assert_eq!(
        stdout(&ok(ord_command(
            &ord,
            &["file", "show", "-r", "main", "app.txt"]
        ))),
        "three\n",
        "branch must take precedence over same-named tag"
    );
    assert_eq!(
        stdout(&ok(ord_command(
            &ord,
            &["file", "show", "-r", "tag:main", "app.txt"]
        ))),
        "one\n",
        "tag:<name> must explicitly resolve the tag"
    );

    // Pack refs and verify packed annotated tag stays intact and can be deleted cleanly via CAS.
    git_ok(&ord, &["pack-refs", "--all"]);
    ok(ord_command(&ord, &["git", "sync"]));
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        ann_tag_oid
    );

    // Deleting an annotated tag in ord removes it from Git via raw tag OID CAS.
    ok(ord_command(&ord, &["tag", "delete", "v2.0.0-ann"]));
    let check_deleted = git_stdout(&ord, &["tag", "-l", "v2.0.0-ann"]);
    assert!(
        check_deleted.is_empty(),
        "expected tag deleted: {check_deleted}"
    );

    // Undoing the tag delete restores the tag in ord and exports it to Git.
    ok(ord_command(&ord, &["undo"]));
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        commit_two
    );

    // Full offline repository verification passes.
    ok(ord_command(&ord, &["verify"]));
}
