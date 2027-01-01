//! Integration tests for read-lock `--dry-run` previews across `ord save`,
//! `ord resolve`, and `ord tag {set, delete}` — verifying human and `--json`
//! parity, filesystem/mtime/content invariance across `.ord/` and the working
//! tree, hook/editor isolation, descendant replay conflicts, and flag guards.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use pqvcs_cli::commands::save::{save_with_terminal_for_test, SaveArgs};
use pqvcs_cli::wc::state::mtime_ns;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

#[derive(Debug, PartialEq, Eq)]
enum FsEntry {
    Dir { mtime: u64 },
    File { mtime: u64, bytes: Vec<u8> },
}

fn snapshot_tree(root: impl AsRef<Path>) -> BTreeMap<PathBuf, FsEntry> {
    let root = root.as_ref();
    fn walk(base: &Path, dir: &Path, out: &mut BTreeMap<PathBuf, FsEntry>) {
        let mut entries: Vec<_> = fs::read_dir(dir).unwrap().map(|e| e.unwrap()).collect();
        entries.sort_by_key(|e| e.file_name());
        for entry in entries {
            let path = entry.path();
            let rel = path.strip_prefix(base).unwrap().to_path_buf();
            let meta = fs::symlink_metadata(&path).unwrap();
            let mtime = mtime_ns(&meta);
            if meta.file_type().is_dir() {
                out.insert(rel, FsEntry::Dir { mtime });
                walk(base, &path, out);
            } else if meta.file_type().is_file() {
                let bytes = fs::read(&path).unwrap();
                out.insert(rel, FsEntry::File { mtime, bytes });
            }
        }
    }
    let mut out = BTreeMap::new();
    walk(root, root, &mut out);
    out
}

fn write_sentinel_hook(path: &Path, sentinel: &Path) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    #[cfg(windows)]
    {
        let script = format!("@echo ran > \"{}\"\r\n@exit /b 1\r\n", sentinel.display());
        fs::write(path, script).unwrap();
    }
    #[cfg(not(windows))]
    {
        use std::os::unix::fs::PermissionsExt;
        let script = format!("#!/bin/sh\necho ran > \"{}\"\nexit 1\n", sentinel.display());
        fs::write(path, script).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o755)).unwrap();
    }
}

fn hook_file(root: impl AsRef<Path>, name: &str) -> PathBuf {
    let root = root.as_ref();
    #[cfg(windows)]
    {
        root.join(".ord").join("hooks").join(format!("{name}.cmd"))
    }
    #[cfg(not(windows))]
    {
        root.join(".ord").join("hooks").join(name)
    }
}

#[test]
fn save_dry_run_previews_all_modes_and_skips_hooks_and_editor() {
    let ord = OrdHarness::shared("dry-run-save");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "initial"]).status.code(),
        Some(0)
    );

    // Enable tracked hooks and install sentinel pre-save & post-save hooks that fail if invoked.
    assert_eq!(
        ord.run_in_process(["config", "set", "allow_tracked_pre_save_hook", "true"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["config", "set", "allow_tracked_hooks", "true"])
            .status
            .code(),
        Some(0)
    );
    let pre_sentinel = ord.dir().join("pre-save-ran");
    let post_sentinel = ord.dir().join("post-save-ran");
    write_sentinel_hook(&hook_file(ord.work(), "pre-save"), &pre_sentinel);
    write_sentinel_hook(&hook_file(ord.work(), "post-save"), &post_sentinel);

    // 1. Clean working copy: --dry-run without --allow-empty fails with NothingToSave,
    //    while --allow-empty --dry-run --json succeeds without mutating anything.
    let before_clean = snapshot_tree(ord.work());
    let nothing = ord.run_in_process(["save", "--dry-run", "--json"]);
    assert_eq!(nothing.status.code(), Some(1));
    assert!(
        stderr(&nothing).contains("\"ok\":false"),
        "{}",
        stderr(&nothing)
    );
    assert_eq!(snapshot_tree(ord.work()), before_clean);

    let empty_dry = ord.run_in_process(["save", "--dry-run", "--allow-empty", "--json"]);
    assert_eq!(empty_dry.status.code(), Some(0), "{}", stderr(&empty_dry));
    assert!(empty_dry.stderr.is_empty(), "{}", stderr(&empty_dry));
    let empty_text = stdout(&empty_dry);
    for needle in [
        "\"schema\":\"pqvcs/save/v1\"",
        "\"dry_run\":true",
        "\"op_id\":null",
        "\"action\":\"save\"",
        "\"summary\":{\"added\":0,\"modified\":0,\"deleted\":0}",
    ] {
        assert!(
            empty_text.contains(needle),
            "missing {needle} in {empty_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_clean);

    // 2. Dirty working copy: normal save, path-scoped save, --amend, and TTY without -m.
    fs::write(ord.work().join("base.txt"), b"v2\n").unwrap();
    fs::write(ord.work().join("added.txt"), b"hello\n").unwrap();
    let before_dirty = snapshot_tree(ord.work());

    let human = ord.run_in_process(["save", "--dry-run"]);
    assert_eq!(human.status.code(), Some(0), "{}", stderr(&human));
    let human_text = stdout(&human);
    assert!(human_text.contains("would save"), "{human_text}");
    assert!(human_text.contains("1 added"), "{human_text}");
    assert!(human_text.contains("1 modified"), "{human_text}");
    assert!(human_text.contains("added.txt"), "{human_text}");
    assert!(human_text.contains("base.txt"), "{human_text}");
    assert_eq!(snapshot_tree(ord.work()), before_dirty);

    // --json without -m succeeds in --dry-run mode.
    let json_full = ord.run_in_process(["save", "--dry-run", "--json"]);
    assert_eq!(json_full.status.code(), Some(0), "{}", stderr(&json_full));
    assert!(json_full.stderr.is_empty(), "{}", stderr(&json_full));
    let json_text = stdout(&json_full);
    for needle in [
        "\"schema\":\"pqvcs/save/v1\"",
        "\"dry_run\":true",
        "\"op_id\":null",
        "\"action\":\"save\"",
        "\"added\":[\"added.txt\"]",
        "\"modified\":[\"base.txt\"]",
        "\"deleted\":[]",
        "\"warnings\":[]",
    ] {
        assert!(
            json_text.contains(needle),
            "missing {needle} in {json_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_dirty);

    // Path-scoped save --dry-run --json includes only the requested path.
    let json_scoped = ord.run_in_process(["save", "--dry-run", "--json", "base.txt"]);
    assert_eq!(
        json_scoped.status.code(),
        Some(0),
        "{}",
        stderr(&json_scoped)
    );
    let scoped_text = stdout(&json_scoped);
    assert!(scoped_text.contains("\"added\":[]"), "{scoped_text}");
    assert!(
        scoped_text.contains("\"modified\":[\"base.txt\"]"),
        "{scoped_text}"
    );
    assert_eq!(snapshot_tree(ord.work()), before_dirty);

    // --amend --dry-run --json previews amending @- without writing.
    let json_amend = ord.run_in_process(["save", "--dry-run", "--amend", "--json"]);
    assert_eq!(json_amend.status.code(), Some(0), "{}", stderr(&json_amend));
    let amend_text = stdout(&json_amend);
    for needle in [
        "\"schema\":\"pqvcs/save/v1\"",
        "\"dry_run\":true",
        "\"op_id\":null",
        "\"action\":\"amend\"",
        "\"description\":\"initial\"",
        "\"added\":[\"added.txt\",\"base.txt\"]",
    ] {
        assert!(
            amend_text.contains(needle),
            "missing {needle} in {amend_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_dirty);

    // --include override works in --dry-run mode.
    let json_include =
        ord.run_in_process(["save", "--dry-run", "--include", "added.txt", "--json"]);
    assert_eq!(
        json_include.status.code(),
        Some(0),
        "{}",
        stderr(&json_include)
    );
    assert_eq!(snapshot_tree(ord.work()), before_dirty);

    // TTY without -m does NOT spawn an editor or write .ord/LAST_EDITMSG.
    let ctx = ord.run_context();
    let key_store = ctx.key_store().unwrap();
    let tty_args = SaveArgs {
        message: Default::default(),
        include: Vec::new(),
        allow_empty: false,
        no_verify: false,
        amend: false,
        fixup: None,
        squash: None,
        no_rebase: false,
        verbose: false,
        patch: false,
        dry_run: true,
        paths: Vec::new(),
    };
    save_with_terminal_for_test(&tty_args, &ctx, &key_store, true).unwrap();
    assert!(!ord.work().join(".ord/LAST_EDITMSG").exists());
    assert_eq!(snapshot_tree(ord.work()), before_dirty);

    // Sentinel hooks were never executed during any dry-run.
    assert!(
        !pre_sentinel.exists(),
        "pre-save hook must not run on --dry-run"
    );
    assert!(
        !post_sentinel.exists(),
        "post-save hook must not run on --dry-run"
    );

    // 3. Active bisect is refused during `ord save --dry-run`.
    assert_eq!(
        ord.run_in_process(["save", "--no-verify", "-m", "second"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["bisect", "start", "--bad", "@-", "--good", "@--"])
            .status
            .code(),
        Some(0)
    );
    let before_bisect = snapshot_tree(ord.work());
    let bisect_dry = ord.run_in_process(["save", "--dry-run", "--allow-empty"]);
    assert_eq!(bisect_dry.status.code(), Some(1));
    assert!(
        stderr(&bisect_dry).contains("bisect"),
        "{}",
        stderr(&bisect_dry)
    );
    assert_eq!(snapshot_tree(ord.work()), before_bisect);
}

#[test]
fn resolve_dry_run_previews_take_mark_resolved_descendants_and_flag_conflicts() {
    let ord = OrdHarness::shared("dry-run-resolve");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("conflict.txt"), b"base\n").unwrap();
    fs::write(ord.work().join("other.txt"), b"base-other\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "base"]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "base"]).status.code(),
        Some(0)
    );

    // Left branch edits both files.
    fs::write(ord.work().join("conflict.txt"), b"left\n").unwrap();
    fs::write(ord.work().join("other.txt"), b"left-other\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "left"]).status.code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "left"]).status.code(),
        Some(0)
    );

    // Right branch diverges from base and edits both files.
    assert_eq!(
        ord.run_in_process(["rebase", "-r", "@", "-d", "base"])
            .status
            .code(),
        Some(0)
    );
    fs::write(ord.work().join("conflict.txt"), b"right\n").unwrap();
    fs::write(ord.work().join("other.txt"), b"right-other\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "right"]).status.code(),
        Some(0)
    );

    // Merge produces conflicts in both files on @.
    assert_eq!(
        ord.run_in_process(["merge", "@-", "left", "-m", "merge"])
            .status
            .code(),
        Some(0)
    );

    let before_wc_conflict = snapshot_tree(ord.work());

    // Clap rejects --dry-run combined with --list, --show, --extract, or --tool.
    for bad in [
        &["resolve", "--dry-run", "--list"][..],
        &["resolve", "--dry-run", "--show", "conflict.txt"][..],
        &[
            "resolve",
            "--dry-run",
            "--extract",
            "out.txt",
            "--side",
            "ours",
            "conflict.txt",
        ][..],
        &["resolve", "--dry-run", "--tool", "vimdiff", "conflict.txt"][..],
    ] {
        let out = ord.run_in_process(bad);
        assert_eq!(
            out.status.code(),
            Some(2),
            "expected usage error for {bad:?}"
        );
    }
    // Bare --dry-run without --take, --mark-resolved, or --cache-import fails cleanly.
    let bare = ord.run_in_process(["resolve", "--dry-run"]);
    assert_eq!(bare.status.code(), Some(1));
    assert!(
        stderr(&bare).contains("--dry-run requires --take, --mark-resolved, or --cache-import"),
        "{}",
        stderr(&bare)
    );
    assert_eq!(snapshot_tree(ord.work()), before_wc_conflict);

    // --take ours conflict.txt --dry-run (human + --json)
    let take_human = ord.run_in_process(["resolve", "--dry-run", "--take", "ours", "conflict.txt"]);
    assert_eq!(take_human.status.code(), Some(0), "{}", stderr(&take_human));
    assert!(
        stdout(&take_human).contains("would resolve conflict.txt (took ours)"),
        "{}",
        stdout(&take_human)
    );
    assert_eq!(snapshot_tree(ord.work()), before_wc_conflict);

    let take_json =
        ord.run_in_process(["resolve", "--dry-run", "--take", "ours", "--all", "--json"]);
    assert_eq!(take_json.status.code(), Some(0), "{}", stderr(&take_json));
    assert!(take_json.stderr.is_empty(), "{}", stderr(&take_json));
    let take_text = stdout(&take_json);
    for needle in [
        "\"schema\":\"pqvcs/resolve/v1\"",
        "\"mode\":\"take\"",
        "\"dry_run\":true",
        "\"op_id\":null",
        "\"replayed_descendants\":0",
        "\"replay_conflicts\":[]",
        "\"path\":\"conflict.txt\",\"action\":\"took ours\"",
        "\"path\":\"other.txt\",\"action\":\"took ours\"",
        "\"working_copy_changes\":[",
        "\"working_copy_summary\":{",
    ] {
        assert!(
            take_text.contains(needle),
            "missing {needle} in {take_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_wc_conflict);

    // --mark-resolved --dry-run refuses while markers remain on disk.
    let markers_err =
        ord.run_in_process(["resolve", "--dry-run", "--mark-resolved", "conflict.txt"]);
    assert_eq!(markers_err.status.code(), Some(1));
    assert!(
        stderr(&markers_err).contains("conflict markers"),
        "{}",
        stderr(&markers_err)
    );
    assert_eq!(snapshot_tree(ord.work()), before_wc_conflict);

    // Edit conflict.txt to remove markers, then preview --mark-resolved --dry-run.
    fs::write(ord.work().join("conflict.txt"), b"manual resolution\n").unwrap();
    let before_mark = snapshot_tree(ord.work());
    let mark_json = ord.run_in_process([
        "resolve",
        "--dry-run",
        "--mark-resolved",
        "conflict.txt",
        "--json",
    ]);
    assert_eq!(mark_json.status.code(), Some(0), "{}", stderr(&mark_json));
    assert!(mark_json.stderr.is_empty(), "{}", stderr(&mark_json));
    let mark_text = stdout(&mark_json);
    for needle in [
        "\"schema\":\"pqvcs/resolve/v1\"",
        "\"mode\":\"mark_resolved\"",
        "\"dry_run\":true",
        "\"op_id\":null",
        "\"path\":\"conflict.txt\",\"action\":\"marked resolved\"",
    ] {
        assert!(
            mark_text.contains(needle),
            "missing {needle} in {mark_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_mark);

    // Now test resolving a non-WC ancestor revision (-r) with a descendant that
    // gets replayed and introduces a replay conflict!
    // Save the conflicted merge (using allow-empty after reverting our manual edit
    // or just save the current state so @- still has conflict on `other.txt`).
    assert_eq!(
        ord.run_in_process(["save", "-m", "conflicted parent"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        ord.run_in_process(["tag", "set", "conflicted-parent"])
            .status
            .code(),
        Some(0)
    );
    // In descendant @, overwrite `other.txt` with a different value so replaying
    // @ onto a resolved `other.txt` triggers a replay conflict.
    fs::write(ord.work().join("other.txt"), b"descendant-edit\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "descendant"])
            .status
            .code(),
        Some(0)
    );

    let before_desc = snapshot_tree(ord.work());
    let desc_human = ord.run_in_process([
        "resolve",
        "-r",
        "conflicted-parent",
        "--dry-run",
        "--take",
        "ours",
        "other.txt",
    ]);
    assert_eq!(desc_human.status.code(), Some(0), "{}", stderr(&desc_human));
    let desc_human_text = stdout(&desc_human);
    assert!(
        desc_human_text.contains("would resolve other.txt (took ours)"),
        "{desc_human_text}"
    );
    assert!(
        desc_human_text.contains("would replay 2 descendants"),
        "{desc_human_text}"
    );
    assert_eq!(snapshot_tree(ord.work()), before_desc);

    let desc_json = ord.run_in_process([
        "resolve",
        "-r",
        "conflicted-parent",
        "--dry-run",
        "--take",
        "ours",
        "other.txt",
        "--json",
    ]);
    assert_eq!(desc_json.status.code(), Some(0), "{}", stderr(&desc_json));
    assert!(desc_json.stderr.is_empty(), "{}", stderr(&desc_json));
    let desc_text = stdout(&desc_json);
    for needle in [
        "\"schema\":\"pqvcs/resolve/v1\"",
        "\"mode\":\"take\"",
        "\"dry_run\":true",
        "\"is_working_copy\":false",
        "\"op_id\":null",
        "\"replayed_descendants\":2",
        "\"replay_conflicts\":[",
        "\"other.txt\"",
        "\"working_copy_changes\":[",
    ] {
        assert!(
            desc_text.contains(needle),
            "missing {needle} in {desc_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_desc);
}

#[test]
fn tag_dry_run_previews_create_move_delete_and_enforces_validations() {
    let ord = OrdHarness::shared("dry-run-tag");
    assert_eq!(
        ord.run_in_process(["init", "--no-git"]).status.code(),
        Some(0)
    );

    fs::write(ord.work().join("a.txt"), b"v1\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v1"]).status.code(),
        Some(0)
    );
    fs::write(ord.work().join("a.txt"), b"v2\n").unwrap();
    assert_eq!(
        ord.run_in_process(["save", "-m", "v2"]).status.code(),
        Some(0)
    );

    let before_create = snapshot_tree(ord.work());

    // Validations enforced under --dry-run.
    let bad_name = ord.run_in_process(["tag", "set", "--dry-run", "--", "-bad"]);
    assert_eq!(bad_name.status.code(), Some(1));
    assert!(stderr(&bad_name).contains("invalid tag name"));

    let wc_ref = ord.run_in_process(["tag", "set", "v1", "-r", "@", "--dry-run"]);
    assert_eq!(wc_ref.status.code(), Some(1));
    assert!(stderr(&wc_ref).contains("working-copy"));

    let missing_del = ord.run_in_process(["tag", "delete", "missing", "--dry-run"]);
    assert_eq!(missing_del.status.code(), Some(1));
    assert!(stderr(&missing_del).contains("does not exist"));

    // Preview tag creation (human + --json).
    let create_human = ord.run_in_process(["tag", "set", "v1.0.0", "-r", "@--", "--dry-run"]);
    assert_eq!(
        create_human.status.code(),
        Some(0),
        "{}",
        stderr(&create_human)
    );
    assert!(
        stdout(&create_human).contains("would create tag v1.0.0 ->"),
        "{}",
        stdout(&create_human)
    );

    let create_json =
        ord.run_in_process(["tag", "set", "v1.0.0", "-r", "@--", "--dry-run", "--json"]);
    assert_eq!(
        create_json.status.code(),
        Some(0),
        "{}",
        stderr(&create_json)
    );
    assert!(create_json.stderr.is_empty(), "{}", stderr(&create_json));
    let create_text = stdout(&create_json);
    for needle in [
        "\"command\":\"tag set\"",
        "\"dry_run\":true",
        "\"action\":\"create\"",
        "\"name\":\"v1.0.0\"",
        "\"created\":true",
        "\"previous_revision\":null",
        "\"op_id\":null",
    ] {
        assert!(
            create_text.contains(needle),
            "missing {needle} in {create_text}"
        );
    }
    assert_eq!(snapshot_tree(ord.work()), before_create);

    // Create the tag for real with --json and verify live output has dry_run: false.
    let live_set = ord.run_in_process(["tag", "set", "v1.0.0", "-r", "@--", "--json"]);
    assert_eq!(live_set.status.code(), Some(0), "{}", stderr(&live_set));
    let live_text = stdout(&live_set);
    assert!(live_text.contains("\"dry_run\":false"), "{live_text}");
    assert!(live_text.contains("\"op_id\":\""), "{live_text}");

    let before_move = snapshot_tree(ord.work());

    // Prefix collision and missing --force refused under --dry-run.
    let prefix_err = ord.run_in_process(["tag", "set", "v1.0.0/sub", "--dry-run"]);
    assert_eq!(prefix_err.status.code(), Some(1));
    assert!(stderr(&prefix_err).contains("conflicts with existing tag"));

    let no_force = ord.run_in_process(["tag", "set", "v1.0.0", "--dry-run"]);
    assert_eq!(no_force.status.code(), Some(1));
    assert!(stderr(&no_force).contains("already exists"));

    // Preview tag move with --force (human + --json).
    let move_human =
        ord.run_in_process(["tag", "set", "v1.0.0", "-r", "@-", "--force", "--dry-run"]);
    assert_eq!(move_human.status.code(), Some(0), "{}", stderr(&move_human));
    let move_human_text = stdout(&move_human);
    assert!(
        move_human_text.contains("would move tag v1.0.0 ->"),
        "{move_human_text}"
    );
    assert!(move_human_text.contains("(was "), "{move_human_text}");

    let move_json = ord.run_in_process([
        "tag",
        "set",
        "v1.0.0",
        "-r",
        "@-",
        "--force",
        "--dry-run",
        "--json",
    ]);
    assert_eq!(move_json.status.code(), Some(0), "{}", stderr(&move_json));
    assert!(move_json.stderr.is_empty(), "{}", stderr(&move_json));
    let move_text = stdout(&move_json);
    for needle in [
        "\"command\":\"tag set\"",
        "\"dry_run\":true",
        "\"action\":\"move\"",
        "\"name\":\"v1.0.0\"",
        "\"created\":false",
        "\"previous_revision\":\"",
        "\"op_id\":null",
    ] {
        assert!(
            move_text.contains(needle),
            "missing {needle} in {move_text}"
        );
    }

    // Preview tag delete (human + --json).
    let del_human = ord.run_in_process(["tag", "delete", "v1.0.0", "--dry-run"]);
    assert_eq!(del_human.status.code(), Some(0), "{}", stderr(&del_human));
    assert!(
        stdout(&del_human).contains("would delete tag v1.0.0 (was "),
        "{}",
        stdout(&del_human)
    );

    let del_json = ord.run_in_process(["tag", "delete", "v1.0.0", "--dry-run", "--json"]);
    assert_eq!(del_json.status.code(), Some(0), "{}", stderr(&del_json));
    assert!(del_json.stderr.is_empty(), "{}", stderr(&del_json));
    let del_text = stdout(&del_json);
    for needle in [
        "\"command\":\"tag delete\"",
        "\"dry_run\":true",
        "\"action\":\"delete\"",
        "\"name\":\"v1.0.0\"",
        "\"previous_revision\":\"",
        "\"op_id\":null",
    ] {
        assert!(del_text.contains(needle), "missing {needle} in {del_text}");
    }
    assert_eq!(snapshot_tree(ord.work()), before_move);

    // Live delete --json also works cleanly.
    let live_del = ord.run_in_process(["tag", "delete", "v1.0.0", "--json"]);
    assert_eq!(live_del.status.code(), Some(0), "{}", stderr(&live_del));
    assert!(stdout(&live_del).contains("\"dry_run\":false"));
}
