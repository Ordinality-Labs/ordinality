//! Integration tests for `ord tag` (`list`, `set`, `delete`), revset tag
//! resolution, `ord log` tag badges, `ord undo`, `ord verify`, and colocated
//! Git tag sync (lightweight + annotated tags).

use std::fs;
use std::process::{Command, Output};
use std::sync::OnceLock;

use pqvcs_cli::keys::current_signer;
use pqvcs_cli::ops::{record, OpIndex};
use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::history::View;
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;
use pqvcs_keystore::KeyStore;

use pqvcs_cli_test_support::git::{
    append_git_config, colocated_repo, git_executable, git_ok, git_text as git_stdout, RepoTemplate,
};
use pqvcs_cli_test_support::{shared_keys, stderr, stdout, OrdHarness};

fn run_ord(ord: &OrdHarness, args: &[&str]) -> Output {
    pqvcs_cli_test_support::git::run_ord_in_process(ord, args)
}

#[test]
fn standalone_tag_lifecycle_revset_log_undo_and_verify() {
    let ord = OrdHarness::shared("tag-standalone");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "release one"]);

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
    let set_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1.0.0"]);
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
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "release two"]);

    let list_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "list"]);
    let list_text = stdout(&list_out);
    assert!(list_text.contains("v1.0.0"), "{list_text}");
    assert!(list_text.contains("release one"), "{list_text}");

    let json_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "list", "--json"]);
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
    let log_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["log"]);
    assert!(
        stdout(&log_out).contains("[v1.0.0]"),
        "{}",
        stdout(&log_out)
    );

    let log_tag = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["log", "-r", "v1.0.0"]);
    assert!(
        stdout(&log_tag).contains("release one"),
        "{}",
        stdout(&log_tag)
    );

    let show_tag = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    );
    assert_eq!(stdout(&show_tag), "v1\n");

    let show_explicit = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["file", "show", "-r", "tag:v1.0.0", "hello.txt"],
    );
    assert_eq!(stdout(&show_explicit), "v1\n");

    // `--force` moves the tag to the newer revision.
    pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["tag", "set", "v1.0.0", "-r", "@-", "--force"],
    );
    let show_moved = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    );
    assert_eq!(stdout(&show_moved), "v2\n");

    // `ord verify` passes on op_type::TAG and pqvcs/view/v2.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);

    // `ord undo` reverts the `--force` move back to v1.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
    let show_undone = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["file", "show", "-r", "v1.0.0", "hello.txt"],
    );
    assert_eq!(stdout(&show_undone), "v1\n");

    // `ord tag delete` removes the tag; `ord undo` brings it back.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "delete", "v1.0.0"]);
    let empty_list = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "list"]);
    assert!(
        stdout(&empty_list).trim().is_empty(),
        "{}",
        stdout(&empty_list)
    );

    let del_missing = run_ord(&ord, &["tag", "delete", "v1.0.0"]);
    assert_eq!(del_missing.status.code(), Some(1));

    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
    let restored_list = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "list"]);
    assert!(
        stdout(&restored_list).contains("v1.0.0"),
        "{}",
        stdout(&restored_list)
    );

    // Final verify passes after all tag + undo operations.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn colocated_git_sync_exports_imports_and_preserves_annotated_tags() {
    let ord = colocated_repo("tag-colocated-git");

    fs::write(ord.work().join("app.txt"), b"one\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "commit one"]);
    let commit_one = git_stdout(&ord, &["rev-parse", "HEAD"]);

    // Create a tag in ord and verify it is exported to Git `refs/tags/v1.0.0`.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1.0.0", "-r", "@-"]);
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
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    let list = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["tag", "list"],
    ));
    assert!(list.contains("v1.0.0"), "{list}");
    assert!(list.contains("v2.0.0-light"), "{list}");
    assert!(list.contains("v2.0.0-ann"), "{list}");

    // Both resolve directly in `ord file show` and `ord log -r`.
    assert_eq!(
        stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["file", "show", "-r", "v2.0.0-light", "app.txt"]
        )),
        "two\n"
    );
    assert_eq!(
        stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["file", "show", "-r", "v2.0.0-ann", "app.txt"]
        )),
        "two\n"
    );

    // Subsequent ord save + export MUST NOT overwrite the unchanged annotated tag object.
    fs::write(ord.work().join("app.txt"), b"three\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "commit three"]);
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
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "main", "-r", "v1.0.0"]);
    assert_eq!(
        stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["file", "show", "-r", "main", "app.txt"]
        )),
        "three\n",
        "branch must take precedence over same-named tag"
    );
    assert_eq!(
        stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
            &ord,
            &["file", "show", "-r", "tag:main", "app.txt"]
        )),
        "one\n",
        "tag:<name> must explicitly resolve the tag"
    );

    // Pack refs and verify packed annotated tag stays intact and can be deleted cleanly via CAS.
    git_ok(&ord, &["pack-refs", "--all"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        ann_tag_oid
    );

    // Deleting an annotated tag in ord removes it from Git via raw tag OID CAS.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "delete", "v2.0.0-ann"]);
    let check_deleted = git_stdout(&ord, &["tag", "-l", "v2.0.0-ann"]);
    assert!(
        check_deleted.is_empty(),
        "expected tag deleted: {check_deleted}"
    );

    // Undoing the tag delete restores the exact original annotated tag object in Git.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v2.0.0-ann"]),
        ann_tag_oid
    );
    assert_eq!(
        git_stdout(&ord, &["cat-file", "-t", "refs/tags/v2.0.0-ann"]),
        "tag"
    );

    // Full offline repository verification passes.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

fn git_supports_reftable() -> bool {
    let version_out = Command::new(git_executable())
        .arg("version")
        .output()
        .unwrap();
    assert!(version_out.status.success(), "{version_out:?}");
    let version_text = String::from_utf8_lossy(&version_out.stdout);
    let version = version_text.strip_prefix("git version ").unwrap();
    let mut parts = version.split('.');
    let major = parts.next().unwrap().parse::<u32>().unwrap();
    let minor = parts.next().unwrap().parse::<u32>().unwrap();
    (major, minor) >= (2, 45)
}

static TAG_FILES_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();
static TAG_REFTABLE_BACKEND: OnceLock<RepoTemplate> = OnceLock::new();

fn colocated_with_backend(name: &str, ref_format: &str) -> OrdHarness {
    let cell = match ref_format {
        "files" => &TAG_FILES_BACKEND,
        "reftable" => &TAG_REFTABLE_BACKEND,
        other => panic!("unexpected ref_format: {other}"),
    };
    cell.get_or_init(|| {
        RepoTemplate::sharing_keys(
            &format!("cli-tag-{ref_format}-template"),
            shared_keys(),
            |ord| {
                git_ok(
                    ord,
                    &[
                        "init",
                        "--quiet",
                        "--template=",
                        &format!("--ref-format={ref_format}"),
                        "-b",
                        "main",
                    ],
                );
                append_git_config(
                    ord,
                    "\n[maintenance]\n\tauto = false\n[gc]\n\tauto = 0\n[core]\n\tautocrlf = false\n",
                );
                fs::write(ord.work().join("app.txt"), b"one\n").unwrap();
                git_ok(ord, &["add", "app.txt"]);
                git_ok(ord, &["commit", "-q", "-m", "commit one"]);
                pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["init"]);
                pqvcs_cli_test_support::git::ok_ord_in_process(ord, &["git", "sync"]);
            },
        )
    })
    .instantiate(name)
}

fn op_count(ord: &OrdHarness) -> usize {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    idx.ops().len()
}

/// Seeds an unexportable colliding tag directly into the operation log and
/// triggers Git export so `.ord/git/export-pending` is left on disk.
fn seed_colliding_tag_export_pending(ord: &OrdHarness, existing_tag: &str, colliding_tag: &str) {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = KeyStore::file(ord.key_dir().to_path_buf());
    let signer = current_signer(&repo, &key_store, SystemClock.now()).unwrap();
    let view_id = idx.current_view().unwrap().clone();
    let view = View::decode(&repo.store().get(&view_id).unwrap()).unwrap();
    let target = view
        .tag(existing_tag.as_bytes())
        .expect("existing tag must be present")
        .clone();
    let mut tags = view.tags().to_vec();
    tags.push((colliding_tag.as_bytes().to_vec(), target));
    let next_view = View::new_with_workspaces(
        view.working_copy.clone(),
        view.branches().to_vec(),
        tags,
        Vec::new(),
    )
    .unwrap();
    record(
        &repo,
        &mut idx,
        &signer,
        op_type::TAG,
        &next_view,
        &[],
        None,
    )
    .unwrap();
    let mapping = pqvcs_cli::git::mapping::load(&repo, &idx).unwrap();
    let err = pqvcs_cli::git::sync::export(&repo, &mut idx, &signer, &mapping)
        .expect_err("colliding tag export must fail");
    assert!(
        ord.work().join(".ord/git/export-pending").is_file(),
        "expected .ord/git/export-pending after failed export ({err})"
    );
}

fn assert_tag_df_collisions_rejected(name: &str, ref_format: &str) {
    let ord = colocated_with_backend(name, ref_format);

    // 1. Existing prefix `v1`, candidate descendant `v1/rc1`.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1"]);
    let ops_before = op_count(&ord);
    for args in [
        &["tag", "set", "v1/rc1"][..],
        &["tag", "set", "v1/rc1", "--force"][..],
    ] {
        let out = run_ord(&ord, args);
        assert_eq!(out.status.code(), Some(1), "{ref_format}: {args:?}");
        let err = stderr(&out);
        assert!(err.contains("v1/rc1"), "{ref_format}: {err}");
        assert!(err.contains("'v1'"), "{ref_format}: {err}");
        assert_eq!(
            op_count(&ord),
            ops_before,
            "{ref_format}: colliding tag must fail before recording an operation"
        );
        assert!(
            !ord.work().join(".ord/git/export-pending").exists(),
            "{ref_format}: export-pending must not be created"
        );
    }

    // Non-colliding sibling names sharing a non-slash prefix are still allowed.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v10"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1-rc1"]);

    // Repository stays completely healthy for status and git sync.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);

    // 2. Existing descendant `rel/v2`, candidate prefix `rel`.
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "rel/v2"]);
    let ops_before = op_count(&ord);
    for args in [
        &["tag", "set", "rel"][..],
        &["tag", "set", "rel", "--force"][..],
    ] {
        let out = run_ord(&ord, args);
        assert_eq!(out.status.code(), Some(1), "{ref_format}: {args:?}");
        let err = stderr(&out);
        assert!(err.contains("'rel'"), "{ref_format}: {err}");
        assert!(err.contains("rel/v2"), "{ref_format}: {err}");
        assert_eq!(
            op_count(&ord),
            ops_before,
            "{ref_format}: colliding prefix tag must fail before recording an operation"
        );
        assert!(
            !ord.work().join(".ord/git/export-pending").exists(),
            "{ref_format}: export-pending must not be created"
        );
    }

    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn tag_set_rejects_df_collisions_on_files_backend() {
    assert_tag_df_collisions_rejected("tag-df-files", "files");
}

#[test]
fn tag_set_rejects_df_collisions_on_reftable_backend() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable tag collision test: installed git is older than 2.45");
        return;
    }
    assert_tag_df_collisions_rejected("tag-df-reftable", "reftable");
}

fn assert_recovery_from_wedged_export_pending_via_undo(name: &str, ref_format: &str) {
    let ord = colocated_with_backend(&format!("{name}-undo"), ref_format);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1"]);
    seed_colliding_tag_export_pending(&ord, "v1", "v1/rc1");

    // Normal sync is blocked by the unexportable pending export.
    let blocked = run_ord(&ord, &["git", "sync"]);
    assert_eq!(blocked.status.code(), Some(1), "{ref_format}");

    // `ord undo` reports the deferred blocked export, undoes the conflict,
    // and clears `.ord/git/export-pending`.
    let undo_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
    assert!(
        stderr(&undo_out).contains("deferred blocked pending Git export"),
        "{ref_format}: {}",
        stderr(&undo_out)
    );
    assert!(
        !ord.work().join(".ord/git/export-pending").exists(),
        "{ref_format}: export-pending must be cleared after undo recovery"
    );
    let tags = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["tag", "list"],
    ));
    assert!(tags.contains("v1"), "{ref_format}: {tags}");
    assert!(!tags.contains("v1/rc1"), "{ref_format}: {tags}");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

fn assert_recovery_from_wedged_export_pending_via_delete_child_tag(name: &str, ref_format: &str) {
    let ord = colocated_with_backend(&format!("{name}-delete-child"), ref_format);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "keep-other"]);
    seed_colliding_tag_export_pending(&ord, "v1", "v1/rc1");

    // Deleting an unrelated tag still fails export and must NOT clear export-pending.
    let still_blocked = run_ord(&ord, &["tag", "delete", "keep-other"]);
    assert_eq!(still_blocked.status.code(), Some(1), "{ref_format}");
    assert!(
        ord.work().join(".ord/git/export-pending").is_file(),
        "{ref_format}: export-pending must remain while replacement export fails"
    );

    // Concurrent non-conflicting Git-side commit on `main`.
    fs::write(ord.work().join("app.txt"), b"two-from-git\n").unwrap();
    git_ok(&ord, &["add", "app.txt"]);
    git_ok(&ord, &["commit", "-q", "-m", "commit two from git"]);
    let git_main = git_stdout(&ord, &["rev-parse", "refs/heads/main"]);

    let del_out =
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "delete", "v1/rc1"]);
    assert!(
        stderr(&del_out).contains("deferred blocked pending Git export"),
        "{ref_format}: {}",
        stderr(&del_out)
    );
    assert!(
        !ord.work().join(".ord/git/export-pending").exists(),
        "{ref_format}: export-pending must be cleared after tag delete recovery"
    );
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/heads/main"]),
        git_main,
        "{ref_format}: concurrent Git-side branch commit must be preserved"
    );
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

fn assert_recovery_from_wedged_export_pending_via_delete_parent_tag(name: &str, ref_format: &str) {
    let ord = colocated_with_backend(&format!("{name}-delete-parent"), ref_format);
    let commit_one = git_stdout(&ord, &["rev-parse", "HEAD"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1"]);
    seed_colliding_tag_export_pending(&ord, "v1", "v1/rc1");

    let del_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "delete", "v1"]);
    assert!(
        stderr(&del_out).contains("deferred blocked pending Git export"),
        "{ref_format}: {}",
        stderr(&del_out)
    );
    assert!(
        !ord.work().join(".ord/git/export-pending").exists(),
        "{ref_format}: export-pending must be cleared after parent tag delete recovery"
    );
    assert!(
        git_stdout(&ord, &["tag", "-l", "v1"]).is_empty(),
        "{ref_format}: v1 should be deleted from Git"
    );
    assert_eq!(
        git_stdout(&ord, &["rev-parse", "refs/tags/v1/rc1"]),
        commit_one,
        "{ref_format}: v1/rc1 should now be exported to Git"
    );
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

fn assert_recovery_from_wedged_export_pending(name: &str, ref_format: &str) {
    // 1. Recovery via `ord undo`.
    assert_recovery_from_wedged_export_pending_via_undo(name, ref_format);
    // 2. Recovery via `ord tag delete <colliding>`.
    assert_recovery_from_wedged_export_pending_via_delete_child_tag(name, ref_format);
    // 3. Recovery via `ord tag delete <existing>` (parent tag D/F swap).
    assert_recovery_from_wedged_export_pending_via_delete_parent_tag(name, ref_format);
}

#[test]
fn recovery_from_wedged_export_pending_on_files_backend() {
    assert_recovery_from_wedged_export_pending("tag-recover-files", "files");
}

#[test]
fn recovery_from_wedged_export_pending_on_ignorecase_files_backend() {
    let ord = colocated_with_backend("tag-recover-ignorecase-files", "files");
    append_git_config(&ord, "\n[core]\n\tignorecase = true\n");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1"]);
    seed_colliding_tag_export_pending(&ord, "v1", "v1/rc1");

    let undo_out = pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["undo"]);
    assert!(
        stderr(&undo_out).contains("deferred blocked pending Git export"),
        "ignorecase files: {}",
        stderr(&undo_out)
    );
    assert!(
        !ord.work().join(".ord/git/export-pending").exists(),
        "ignorecase files: export-pending must be cleared after undo recovery"
    );
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["status"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["git", "sync"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn recovery_from_wedged_export_pending_via_undo_on_reftable_backend() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable tag recovery test: installed git is older than 2.45");
        return;
    }
    assert_recovery_from_wedged_export_pending_via_undo("tag-recover-reftable", "reftable");
}

#[test]
fn recovery_from_wedged_export_pending_via_delete_child_tag_on_reftable_backend() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable tag recovery test: installed git is older than 2.45");
        return;
    }
    assert_recovery_from_wedged_export_pending_via_delete_child_tag(
        "tag-recover-reftable",
        "reftable",
    );
}

#[test]
fn recovery_from_wedged_export_pending_via_delete_parent_tag_on_reftable_backend() {
    if !git_supports_reftable() {
        eprintln!("skipping reftable tag recovery test: installed git is older than 2.45");
        return;
    }
    assert_recovery_from_wedged_export_pending_via_delete_parent_tag(
        "tag-recover-reftable",
        "reftable",
    );
}

fn strip_ansi(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' && chars.peek() == Some(&'[') {
            chars.next();
            for c in chars.by_ref() {
                if c == 'm' {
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
fn tag_presentation_styling_time_quiet_escaping_and_json_parity() {
    let ord = OrdHarness::shared("tag-presentation");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["save", "-m", "rel \x1b[31mhostile\nmsg"],
    );
    let set_colored = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=always", "tag", "set", "v1.0.0"],
    );
    let set_text = stdout(&set_colored);
    assert!(set_text.contains("\x1b[1;32mtagged\x1b[0m"), "{set_text:?}");
    assert!(set_text.contains("\x1b[1;36mv1.0.0\x1b[0m"), "{set_text:?}");
    assert!(
        strip_ansi(&set_text).starts_with("tagged v1.0.0 -> "),
        "{set_text:?}"
    );

    let colored = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=always", "--time=utc", "--no-pager", "tag", "list"],
    );
    let plain = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=never", "--time=utc", "--no-pager", "tag", "list"],
    );
    let colored_text = stdout(&colored);
    let plain_text = stdout(&plain);
    assert!(
        colored_text.contains("\x1b[1;36mv1.0.0\x1b[0m"),
        "{colored_text:?}"
    );
    assert!(colored_text.contains("\x1b[1;35m"), "{colored_text:?}");
    assert!(colored_text.contains("\x1b[1;34m"), "{colored_text:?}");
    assert!(colored_text.contains("\x1b[36m"), "{colored_text:?}");
    assert!(!plain_text.contains('\x1b'), "{plain_text:?}");
    assert_eq!(strip_ansi(&colored_text), plain_text);
    assert!(
        plain_text.contains("rel \\x1b[31mhostile\\x0amsg"),
        "{plain_text}"
    );

    let rel = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=never", "--time=relative", "tag", "list"],
    ));
    assert!(rel.contains("just now") || rel.contains("ago"), "{rel}");

    let quiet_list =
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["--quiet", "tag", "list"]);
    assert!(stdout(&quiet_list).is_empty(), "{}", stdout(&quiet_list));

    // Snapshot warning + stdout confirmation both suppressed by `--quiet`.
    fs::create_dir_all(ord.work().join("nested")).unwrap();
    fs::write(ord.work().join("nested/keep.txt"), b"x\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "track nested"]);
    fs::create_dir_all(ord.work().join("nested/.git")).unwrap();
    let normal_set =
        pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v2.0.0"]);
    assert!(
        stderr(&normal_set).contains("ord: warning:"),
        "{}",
        stderr(&normal_set)
    );
    let quiet_del = pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--quiet", "tag", "delete", "v2.0.0"],
    );
    assert!(stdout(&quiet_del).is_empty(), "{}", stdout(&quiet_del));
    assert!(stderr(&quiet_del).is_empty(), "{}", stderr(&quiet_del));

    // `--json` parity under `--color=always`.
    let json_colored = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=always", "tag", "list", "--json"],
    ));
    let json_plain = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=never", "tag", "list", "--json"],
    ));
    assert!(!json_colored.contains('\x1b'), "{json_colored:?}");
    assert_eq!(json_colored, json_plain);
}

#[test]
fn tag_list_shared_revisions_human_and_json_parity() {
    let ord = OrdHarness::shared("tag-list-shared-rev");
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("hello.txt"), b"v1\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "shared release"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1.0.0"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v1.0.0-alias"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "release/latest"]);

    fs::write(ord.work().join("hello.txt"), b"v2\n").unwrap();
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["save", "-m", "second release"]);
    pqvcs_cli_test_support::git::ok_ord_in_process(&ord, &["tag", "set", "v2.0.0"]);

    let human = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["--color=never", "tag", "list"],
    ));
    assert!(human.contains("v1.0.0"), "{human}");
    assert!(human.contains("v1.0.0-alias"), "{human}");
    assert!(human.contains("release/latest"), "{human}");
    assert!(human.contains("v2.0.0"), "{human}");
    assert_eq!(human.matches("shared release").count(), 3, "{human}");
    assert_eq!(human.matches("second release").count(), 1, "{human}");

    let json = stdout(&pqvcs_cli_test_support::git::ok_ord_in_process(
        &ord,
        &["tag", "list", "--json"],
    ));
    assert!(
        json.starts_with(
            "{\"schema\":\"ordinality.cli.v1\",\"command\":\"tag list\",\"ok\":true,\"data\":{\"tags\":["
        ),
        "{json}"
    );
    for tag in ["v1.0.0", "v1.0.0-alias", "release/latest", "v2.0.0"] {
        assert!(json.contains(&format!("\"name\":\"{tag}\"")), "{json}");
    }
    let marker = "\"name\":\"v1.0.0\",";
    let rest = &json[json.find(marker).expect("v1.0.0 entry") + marker.len()..];
    let shared_ids = &rest[..rest.find('}').expect("closing brace")];
    assert_eq!(json.matches(shared_ids).count(), 3, "{json}");
}
