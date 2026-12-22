//! Integration tests for `ord tag` (`list`, `set`, `delete`), revset tag
//! resolution, `ord log` tag badges, `ord undo`, `ord verify`, and colocated
//! Git tag sync (lightweight + annotated tags).

use std::fs;
use std::process::Output;

use crate::cli_git_colocate::{git_ok, ok, sor_command};
use crate::common::Sor;

fn run_sor(sor: &Sor, args: &[&str]) -> Output {
    sor_command(sor, args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8(out.stdout.clone()).unwrap()
}

fn stderr(out: &Output) -> String {
    String::from_utf8(out.stderr.clone()).unwrap()
}

fn git_stdout(sor: &Sor, args: &[&str]) -> String {
    String::from_utf8(git_ok(sor, args))
        .unwrap()
        .trim()
        .to_owned()
}

#[test]
fn standalone_tag_lifecycle_revset_log_undo_and_verify() {
    let sor = Sor::new("tag-standalone");
    ok(sor_command(&sor, &["init", "--no-git"]));

    fs::write(sor.work().join("hello.txt"), b"v1\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "release one"]));

    // Invalid tag names are rejected.
    for bad in ["-leading-dash", "a..b", "has space", "bad.lock", "a//b"] {
        let out = run_sor(&sor, &["tag", "set", "--", bad]);
        assert_eq!(out.status.code(), Some(1), "expected {bad} to fail");
        assert!(
            stderr(&out).contains("invalid tag name"),
            "{}",
            stderr(&out)
        );
    }

    // Tagging `@` is refused.
    let at_err = run_sor(&sor, &["tag", "set", "v1.0.0", "-r", "@"]);
    assert_eq!(at_err.status.code(), Some(1));
    assert!(
        stderr(&at_err).contains("working-copy"),
        "{}",
        stderr(&at_err)
    );

    // Default target is `@-`.
    let set_out = ok(sor_command(&sor, &["tag", "set", "v1.0.0"]));
    assert!(
        stdout(&set_out).contains("tagged v1.0.0"),
        "{}",
        stdout(&set_out)
    );

    // Duplicate tag without --force fails.
    let dup = run_sor(&sor, &["tag", "set", "v1.0.0", "-r", "@-"]);
    assert_eq!(dup.status.code(), Some(1));
    assert!(stderr(&dup).contains("already exists"), "{}", stderr(&dup));

    // Save a second revision; tag v1.0.0 must be preserved across saves.
    fs::write(sor.work().join("hello.txt"), b"v2\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "release two"]));

    let list_out = ok(sor_command(&sor, &["tag", "list"]));
    let list_text = stdout(&list_out);
    assert!(list_text.contains("v1.0.0"), "{list_text}");
    assert!(list_text.contains("release one"), "{list_text}");

    let json_out = ok(sor_command(&sor, &["tag", "list", "--json"]));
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
    let log_out = ok(sor_command(&sor, &["log"]));
    assert!(
        stdout(&log_out).contains("[v1.0.0]"),
        "{}",
        stdout(&log_out)
    );

    let log_tag = ok(sor_command(&sor, &["log", "-r", "v1.0.0"]));
    assert!(
        stdout(&log_tag).contains("release one"),
        "{}",
        stdout(&log_tag)
    );

    let show_tag = ok(sor_command(
        &sor,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_tag), "v1\n");

    let show_explicit = ok(sor_command(
        &sor,
        &["file", "show", "-r", "tag:v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_explicit), "v1\n");

    // `--force` moves the tag to the newer revision.
    ok(sor_command(
        &sor,
        &["tag", "set", "v1.0.0", "-r", "@-", "--force"],
    ));
    let show_moved = ok(sor_command(
        &sor,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_moved), "v2\n");

    // `ord verify` passes on op_type::TAG and pqvcs/view/v2.
    ok(sor_command(&sor, &["verify"]));

    // `ord undo` reverts the `--force` move back to v1.
    ok(sor_command(&sor, &["undo"]));
    let show_undone = ok(sor_command(
        &sor,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    ));
    assert_eq!(stdout(&show_undone), "v1\n");

    // `ord tag delete` removes the tag; `ord undo` brings it back.
    ok(sor_command(&sor, &["tag", "delete", "v1.0.0"]));
    let empty_list = ok(sor_command(&sor, &["tag", "list"]));
    assert!(
        stdout(&empty_list).trim().is_empty(),
        "{}",
        stdout(&empty_list)
    );

    let del_missing = run_sor(&sor, &["tag", "delete", "v1.0.0"]);
    assert_eq!(del_missing.status.code(), Some(1));

    ok(sor_command(&sor, &["undo"]));
    let restored_list = ok(sor_command(&sor, &["tag", "list"]));
    assert!(
        stdout(&restored_list).contains("v1.0.0"),
        "{}",
        stdout(&restored_list)
    );

    // Final verify passes after all tag + undo operations.
    ok(sor_command(&sor, &["verify"]));
}

#[test]
fn colocated_git_sync_exports_imports_and_preserves_annotated_tags() {
    let sor = Sor::new("tag-colocated-git");
    ok(sor_command(&sor, &["init"]));

    fs::write(sor.work().join("app.txt"), b"one\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "commit one"]));
    let commit_one = git_stdout(&sor, &["rev-parse", "HEAD"]);

    // Create a tag in ord and verify it is exported to Git `refs/tags/v1.0.0`.
    ok(sor_command(&sor, &["tag", "set", "v1.0.0", "-r", "@-"]));
    assert_eq!(
        git_stdout(&sor, &["rev-parse", "refs/tags/v1.0.0"]),
        commit_one
    );
    assert_eq!(
        git_stdout(&sor, &["cat-file", "-t", "refs/tags/v1.0.0"]),
        "commit"
    );

    // Create a second commit in Git with both a lightweight tag and an annotated tag.
    fs::write(sor.work().join("app.txt"), b"two\n").unwrap();
    git_ok(&sor, &["add", "app.txt"]);
    git_ok(&sor, &["commit", "-m", "commit two"]);
    let commit_two = git_stdout(&sor, &["rev-parse", "HEAD"]);
    git_ok(&sor, &["tag", "v2.0.0-light"]);
    git_ok(
        &sor,
        &["tag", "-a", "v2.0.0-ann", "-m", "annotated release"],
    );
    let ann_tag_oid = git_stdout(&sor, &["rev-parse", "refs/tags/v2.0.0-ann"]);
    assert_ne!(ann_tag_oid, commit_two);
    assert_eq!(
        git_stdout(&sor, &["cat-file", "-t", "refs/tags/v2.0.0-ann"]),
        "tag"
    );

    // Sync imports both lightweight and annotated Git tags.
    ok(sor_command(&sor, &["git", "sync"]));
    let list = stdout(&ok(sor_command(&sor, &["tag", "list"])));
    assert!(list.contains("v1.0.0"), "{list}");
    assert!(list.contains("v2.0.0-light"), "{list}");
    assert!(list.contains("v2.0.0-ann"), "{list}");

    // Both resolve directly in `ord file show` and `ord log -r`.
    assert_eq!(
        stdout(&ok(sor_command(
            &sor,
            &["file", "show", "-r", "v2.0.0-light", "app.txt"]
        ))),
        "two\n"
    );
    assert_eq!(
        stdout(&ok(sor_command(
            &sor,
            &["file", "show", "-r", "v2.0.0-ann", "app.txt"]
        ))),
        "two\n"
    );

    // Subsequent ord save + export MUST NOT overwrite the unchanged annotated tag object.
    fs::write(sor.work().join("app.txt"), b"three\n").unwrap();
    ok(sor_command(&sor, &["save", "-m", "commit three"]));
    assert_eq!(
        git_stdout(&sor, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        ann_tag_oid,
        "annotated Git tag object must remain untouched when target commit is unchanged"
    );
    assert_eq!(
        git_stdout(&sor, &["cat-file", "-t", "refs/tags/v2.0.0-ann"]),
        "tag"
    );

    // Branch/tag collision: create a tag named `main` pointing to commit one,
    // while branch `main` points to commit three.
    ok(sor_command(&sor, &["tag", "set", "main", "-r", "v1.0.0"]));
    assert_eq!(
        stdout(&ok(sor_command(
            &sor,
            &["file", "show", "-r", "main", "app.txt"]
        ))),
        "three\n",
        "branch must take precedence over same-named tag"
    );
    assert_eq!(
        stdout(&ok(sor_command(
            &sor,
            &["file", "show", "-r", "tag:main", "app.txt"]
        ))),
        "one\n",
        "tag:<name> must explicitly resolve the tag"
    );

    // Pack refs and verify packed annotated tag stays intact and can be deleted cleanly via CAS.
    git_ok(&sor, &["pack-refs", "--all"]);
    ok(sor_command(&sor, &["git", "sync"]));
    assert_eq!(
        git_stdout(&sor, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        ann_tag_oid
    );

    // Deleting an annotated tag in ord removes it from Git via raw tag OID CAS.
    ok(sor_command(&sor, &["tag", "delete", "v2.0.0-ann"]));
    let check_deleted = git_stdout(&sor, &["tag", "-l", "v2.0.0-ann"]);
    assert!(
        check_deleted.is_empty(),
        "expected tag deleted: {check_deleted}"
    );

    // Undoing the tag delete restores the tag in ord and exports it to Git.
    ok(sor_command(&sor, &["undo"]));
    assert_eq!(
        git_stdout(&sor, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        commit_two
    );

    // Full offline repository verification passes.
    ok(sor_command(&sor, &["verify"]));
}
