//! End-to-end CLI integration tests for `ord shelve {push, list, show, apply, pop, drop}`.

use std::fs;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::{Change, EntryKind, Tree, View};
use pqvcs_kernel::record::op_type;
use pqvcs_kernel::store::ObjectStore;

use pqvcs_cli_test_support::fixture::Hist;
use pqvcs_cli_test_support::{
    init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok, read_work as read,
    stderr, stdout, write_work as write, OrdHarness,
};

fn save(ord: &OrdHarness, message: &str) {
    let mut hist = Hist::open_ord(ord);
    hist.save_worktree(message);
    hist.close();
}

fn save_count(ord: &OrdHarness) -> usize {
    inspect(ord, |_, idx| {
        idx.ops()
            .iter()
            .filter(|op| op.op_type == op_type::SAVE)
            .count()
    })
}

fn write_legacy_shelf_manifest(
    ord: &OrdHarness,
    name: &str,
    base_tree: &ObjectId,
    shelf_tree: &ObjectId,
    message: Option<&str>,
) -> std::path::PathBuf {
    let dir = ord.work().join(".ord/shelves");
    fs::create_dir_all(&dir).unwrap();
    let path = dir.join(format!("{name}.json"));
    let msg_field = match message {
        Some(m) => format!(",\"message\":\"{m}\""),
        None => String::new(),
    };
    let body = format!(
        "{{\"base_tree\":\"{}\",\"created_at\":1700000000000{msg_field},\"name\":\"{name}\",\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{}\"}}\n",
        base_tree.render(),
        shelf_tree.render(),
    );
    fs::write(&path, body).unwrap();
    path
}

#[test]
fn shelve_push_list_show_pop_lifecycle_and_verify() {
    let ord = OrdHarness::shared("shelve-lifecycle");
    init_repo(&ord);
    write(&ord, "auth.txt", b"line 1\nline 2\nline 3\n");
    save(&ord, "base");
    let saves_before = save_count(&ord);

    // Make uncommitted edits and push to a named shelf (stored in the signed oplog).
    write(&ord, "auth.txt", b"line 1\nline 2 edited\nline 3\n");
    write(&ord, "new_file.txt", b"brand new\n");

    let push_out = ok(ord.run_in_process(["shelve", "push", "feature-wip", "-m", "auth refactor"]));
    let push_text = stdout(&push_out);
    assert!(push_text.contains("[feature-wip]"), "stdout={push_text}");
    assert!(push_text.contains("auth refactor"), "stdout={push_text}");

    // Working copy is restored to @-, no new saved revision was created, and no legacy JSON was written.
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2\nline 3\n");
    assert!(!ord.work().join("new_file.txt").exists());
    assert_eq!(save_count(&ord), saves_before);
    assert!(!ord.work().join(".ord/shelves/feature-wip.json").exists());

    // ord verify passes cleanly.
    ok(ord.run_in_process(["verify"]));

    // ord shelve list and ord stash list both show the unified named stash.
    let list_out = ok(ord.run_in_process(["shelve", "list"]));
    let list_text = stdout(&list_out);
    assert!(list_text.contains("feature-wip"), "{list_text}");
    assert!(list_text.contains("auth refactor"), "{list_text}");

    // ord shelve show displays the diff between base_tree and stash_tree.
    let show_out = ok(ord.run_in_process(["shelve", "show", "feature-wip"]));
    let show_text = stdout(&show_out);
    assert!(show_text.contains("feature-wip"), "{show_text}");
    assert!(show_text.contains("Message:  auth refactor"), "{show_text}");
    assert!(show_text.contains("+line 2 edited"), "{show_text}");
    assert!(show_text.contains("new_file.txt"), "{show_text}");

    // ord shelve pop reapplies cleanly and removes it from the active stash stack.
    let pop_out = ok(ord.run_in_process(["shelve", "pop", "feature-wip"]));
    let pop_text = stdout(&pop_out);
    assert!(pop_text.contains("popped"), "{pop_text}");
    assert!(pop_text.contains("feature-wip"), "{pop_text}");
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2 edited\nline 3\n");
    assert_eq!(read(&ord, "new_file.txt"), b"brand new\n");
    assert_eq!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))),
        "no stashes\n"
    );

    ok(ord.run_in_process(["verify"]));
}

#[test]
fn shelve_push_path_scoped_and_reapply() {
    let ord = OrdHarness::shared("shelve-path-scoped");
    init_repo(&ord);
    write(&ord, "a.txt", b"a-base\n");
    write(&ord, "b.txt", b"b-base\n");
    save(&ord, "base");

    write(&ord, "a.txt", b"a-wip\n");
    write(&ord, "b.txt", b"b-wip\n");

    ok(ord.run_in_process(["shelve", "push", "only-a", "a.txt"]));

    // a.txt restored to @-, b.txt kept dirty.
    assert_eq!(read(&ord, "a.txt"), b"a-base\n");
    assert_eq!(read(&ord, "b.txt"), b"b-wip\n");
    let show_text = stdout(&ok(ord.run_in_process(["shelve", "show", "only-a"])));
    assert!(show_text.contains("a.txt"), "{show_text}");
    assert!(!show_text.contains("b.txt"), "{show_text}");

    // Popping merges a.txt back without losing b.txt's edit.
    ok(ord.run_in_process(["shelve", "pop", "only-a"]));
    assert_eq!(read(&ord, "a.txt"), b"a-wip\n");
    assert_eq!(read(&ord, "b.txt"), b"b-wip\n");
    assert_eq!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))),
        "no stashes\n"
    );
}

#[test]
fn shelve_diverged_3way_merge_clean_and_conflict_with_resolve() {
    let ord = OrdHarness::shared("shelve-3way-merge");
    init_repo(&ord);
    write(
        &ord,
        "shared.txt",
        b"line 1\nline 2\nline 3\nline 4\nline 5\n",
    );
    save(&ord, "base");

    // Shelve edit on line 1 (non-overlapping with later line 5 edit).
    write(
        &ord,
        "shared.txt",
        b"line 1 from shelf\nline 2\nline 3\nline 4\nline 5\n",
    );
    ok(ord.run_in_process(["shelve", "push", "clean-shelf"]));

    // Advance base with an urgent fix on line 5.
    write(
        &ord,
        "shared.txt",
        b"line 1\nline 2\nline 3\nline 4\nline 5 urgent fix\n",
    );
    save(&ord, "urgent fix");

    // Pop merges non-overlapping edits cleanly and drops the stash.
    let pop_clean = ok(ord.run_in_process(["shelve", "pop", "clean-shelf"]));
    assert!(
        stdout(&pop_clean).contains("popped") && stdout(&pop_clean).contains("clean-shelf"),
        "{}",
        stdout(&pop_clean)
    );
    assert_eq!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))),
        "no stashes\n"
    );
    assert_eq!(
        read(&ord, "shared.txt"),
        b"line 1 from shelf\nline 2\nline 3\nline 4\nline 5 urgent fix\n"
    );
    save(&ord, "after clean merge");

    // Now create an overlapping shelf on line 1.
    write(
        &ord,
        "shared.txt",
        b"line 1 shelf conflict\nline 2\nline 3\nline 4\nline 5 urgent fix\n",
    );
    ok(ord.run_in_process(["shelve", "push", "conflict-shelf"]));

    // Modify line 1 differently and save.
    write(
        &ord,
        "shared.txt",
        b"line 1 main conflict\nline 2\nline 3\nline 4\nline 5 urgent fix\n",
    );
    save(&ord, "diverge line 1");

    // Pop encounters a conflict: keeps the stash entry and records EntryKind::Conflict.
    let pop_conflict = ok(ord.run_in_process(["shelve", "pop", "conflict-shelf"]));
    let pop_text = stdout(&pop_conflict);
    assert!(pop_text.contains("1 conflicted path"), "{pop_text}");
    assert!(pop_text.contains("kept"), "{pop_text}");
    assert!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))).contains("conflict-shelf"),
        "conflict-shelf should remain active after conflicted pop"
    );

    // Verify tree holds a first-class EntryKind::Conflict entry.
    let is_conflict = inspect(&ord, |repo, idx| {
        let view_id = idx.current_view().unwrap();
        let view: View = get(repo, view_id);
        let change: Change = get(repo, &view.working_copy);
        let tree: Tree = get(repo, &change.tree);
        tree.entries()
            .iter()
            .any(|e| e.name == b"shared.txt" && e.kind == EntryKind::Conflict)
    });
    assert!(is_conflict, "expected EntryKind::Conflict for shared.txt");

    // ord resolve --list sees the conflict and ord resolve resolves it.
    let resolve_list = ok(ord.run_in_process(["resolve", "--list"]));
    assert!(
        stdout(&resolve_list).contains("shared.txt"),
        "{}",
        stdout(&resolve_list)
    );
    ok(ord.run_in_process(["resolve", "--take", "current", "shared.txt"]));
    assert_eq!(
        read(&ord, "shared.txt"),
        b"line 1 main conflict\nline 2\nline 3\nline 4\nline 5 urgent fix\n"
    );

    // Drop the preserved stash after resolving.
    ok(ord.run_in_process(["shelve", "drop", "conflict-shelf"]));
    assert_eq!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))),
        "no stashes\n"
    );
    ok(ord.run_in_process(["verify"]));
}

#[test]
fn shelve_gc_retains_active_shelves_and_reclaims_after_drop() {
    let ord = OrdHarness::shared("shelve-gc-roots");
    init_repo(&ord);
    write(&ord, "a.txt", b"a-v1\n");
    write(&ord, "b.txt", b"b-v1\n");
    save(&ord, "base");

    // Signed stash survives GC because it is referenced by the signed operation log.
    write(&ord, "a.txt", b"a-shelved-1\n");
    write(&ord, "b.txt", b"b-dirty-1\n");
    ok(ord.run_in_process(["shelve", "push", "keep-me", "a.txt"]));

    // Also create a legacy `.ord/shelves/legacy-drop.json` referencing a standalone tree
    // not referenced by the oplog, and verify GC retains it while active and reclaims after drop.
    let (base_tree, legacy_tree) = {
        let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
        let (idx, _) = pqvcs_cli::ops::OpIndex::open(&repo).unwrap();
        let view: View = get(&repo, idx.current_view().unwrap());
        let wc: Change = get(&repo, &view.working_copy);
        let base_change: Change = get(&repo, &wc.parents[0]);
        let blob_id = repo
            .store()
            .put(
                &pqvcs_kernel::encoding::Canonical::encode(&pqvcs_kernel::object::Blob {
                    content: b"legacy-only-content\n".to_vec(),
                })
                .unwrap(),
            )
            .unwrap();
        let legacy_tree_obj = Tree::new(vec![pqvcs_kernel::history::TreeEntry {
            name: b"a.txt".to_vec(),
            kind: EntryKind::File,
            target: blob_id,
        }])
        .unwrap();
        let legacy_tree = repo
            .store()
            .put(&pqvcs_kernel::encoding::Canonical::encode(&legacy_tree_obj).unwrap())
            .unwrap();
        (base_change.tree, legacy_tree)
    };
    let legacy_manifest = write_legacy_shelf_manifest(
        &ord,
        "legacy-drop",
        &base_tree,
        &legacy_tree,
        Some("legacy wip"),
    );

    // Run GC while both signed stash and legacy shelf are active.
    ok(ord.run_in_process(["gc", "--force"]));
    let show_after_gc = ok(ord.run_in_process(["shelve", "show", "keep-me"]));
    assert!(
        stdout(&show_after_gc).contains("+a-shelved-1"),
        "{}",
        stdout(&show_after_gc)
    );
    let show_legacy = ok(ord.run_in_process(["stash", "show", "legacy-drop"]));
    assert!(
        stdout(&show_legacy).contains("+legacy-only-content"),
        "{}",
        stdout(&show_legacy)
    );

    // `ord stash clear` clears signed stashes without deleting legacy `.ord/shelves/*.json`.
    ok(ord.run_in_process(["stash", "clear"]));
    assert!(
        legacy_manifest.is_file(),
        "ord stash clear must not delete legacy shelf manifests"
    );

    // Drop the legacy shelf explicitly and verify GC reclaims its unreferenced tree.
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert!(repo.store().get(&legacy_tree).is_ok());
    }
    ok(ord.run_in_process(["shelve", "drop", "legacy-drop"]));
    assert!(!legacy_manifest.exists());
    // Use `--full` because the dropped legacy shelf accounts for < 20% of the
    // already-packed base packfile and routine geometric GC defers rewriting it.
    let gc_out = ok(ord.run_in_process(["gc", "--full", "--force", "--json"]));
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert!(
        repo.store().get(&legacy_tree).is_err(),
        "dropped legacy shelf_tree should be reclaimed by ord gc; gc={}",
        stdout(&gc_out)
    );
}

#[test]
fn shelve_damaged_or_unknown_version_manifest_errors_with_path() {
    let ord = OrdHarness::shared("shelve-damaged");
    init_repo(&ord);
    write(&ord, "f.txt", b"v1\n");
    save(&ord, "base");

    let shelves_dir = ord.work().join(".ord/shelves");
    fs::create_dir_all(&shelves_dir).unwrap();

    // Unknown schema version.
    let unknown_path = shelves_dir.join("future.json");
    let fake_id = format!("sha384:{}", "a".repeat(96));
    fs::write(
        &unknown_path,
        format!(
            "{{\"base_tree\":\"{fake_id}\",\"created_at\":1,\"name\":\"future\",\"schema\":\"pqvcs/shelf/v99\",\"shelf_tree\":\"{fake_id}\"}}\n"
        ),
    )
    .unwrap();

    for cmd in [
        vec!["shelve", "list"],
        vec!["shelve", "show", "future"],
        vec!["shelve", "apply", "future"],
        vec!["shelve", "pop", "future"],
        vec!["gc"],
    ] {
        let out = ord.run_in_process(&cmd);
        assert_ne!(out.status.code(), Some(0), "cmd={cmd:?} should fail");
        let err = stderr(&out);
        assert!(err.contains("future.json"), "cmd={cmd:?} err={err}");
        assert!(err.contains("pqvcs/shelf/v99"), "cmd={cmd:?} err={err}");
    }

    // Replace with damaged JSON.
    fs::remove_file(&unknown_path).unwrap();
    let broken_path = shelves_dir.join("broken.json");
    fs::write(&broken_path, b"{corrupt").unwrap();
    let out = ord.run_in_process(["shelve", "list"]);
    assert_ne!(out.status.code(), Some(0));
    let err = stderr(&out);
    assert!(err.contains("broken.json"), "err={err}");
}

#[test]
fn shelve_json_envelope_all_subcommands_and_dry_run() {
    let ord = OrdHarness::shared("shelve-json-dry-run");
    init_repo(&ord);
    write(&ord, "doc.txt", b"hello\n");
    save(&ord, "base");
    write(&ord, "doc.txt", b"hello wip\n");

    let ops_before = inspect(&ord, |_, idx| idx.ops().len());

    // push --dry-run --json makes zero mutations.
    let dry_push = ok(ord.run_in_process([
        "shelve",
        "push",
        "wip",
        "-m",
        "draft",
        "--dry-run",
        "--json",
    ]));
    let dry_push_s = stdout(&dry_push);
    assert!(
        dry_push_s.contains("\"schema\":\"ordinality.cli.v1\""),
        "{dry_push_s}"
    );
    assert!(dry_push_s.contains("\"ok\":true"), "{dry_push_s}");
    assert!(dry_push_s.contains("\"dry_run\":true"), "{dry_push_s}");
    assert_eq!(read(&ord, "doc.txt"), b"hello wip\n");
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_before);

    // Real push --json.
    let push_out = ok(ord.run_in_process(["shelve", "push", "wip", "-m", "draft", "--json"]));
    let push_s = stdout(&push_out);
    assert!(push_s.contains("\"ok\":true"), "{push_s}");
    assert!(push_s.contains("\"dry_run\":false"), "{push_s}");
    assert!(push_s.contains("\"name\":\"wip\""), "{push_s}");

    // list --json.
    let list_out = ok(ord.run_in_process(["shelve", "list", "--json"]));
    let list_s = stdout(&list_out);
    assert!(list_s.contains("\"ok\":true"), "{list_s}");
    assert!(list_s.contains("\"label\":\"wip\""), "{list_s}");

    // show --json.
    let show_out = ok(ord.run_in_process(["shelve", "show", "wip", "--json"]));
    let show_s = stdout(&show_out);
    assert!(show_s.contains("\"ok\":true"), "{show_s}");
    assert!(show_s.contains("\"files\":["), "{show_s}");

    // apply --dry-run --json makes zero mutations.
    let ops_after_push = inspect(&ord, |_, idx| idx.ops().len());
    let dry_apply = ok(ord.run_in_process(["shelve", "apply", "wip", "--dry-run", "--json"]));
    let dry_apply_s = stdout(&dry_apply);
    assert!(dry_apply_s.contains("\"ok\":true"), "{dry_apply_s}");
    assert!(dry_apply_s.contains("\"dry_run\":true"), "{dry_apply_s}");
    assert_eq!(read(&ord, "doc.txt"), b"hello\n");
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_after_push);

    // pop --dry-run --json makes zero mutations.
    let dry_pop = ok(ord.run_in_process(["shelve", "pop", "wip", "--dry-run", "--json"]));
    let dry_pop_s = stdout(&dry_pop);
    assert!(dry_pop_s.contains("\"ok\":true"), "{dry_pop_s}");
    assert!(dry_pop_s.contains("\"would_drop\":true"), "{dry_pop_s}");

    // drop --dry-run --json makes zero mutations.
    let dry_drop = ok(ord.run_in_process(["shelve", "drop", "wip", "--dry-run", "--json"]));
    let dry_drop_s = stdout(&dry_drop);
    assert!(dry_drop_s.contains("\"ok\":true"), "{dry_drop_s}");
    assert!(dry_drop_s.contains("\"dropped\":false"), "{dry_drop_s}");

    // Real apply --json keeps stash.
    let apply_out = ok(ord.run_in_process(["shelve", "apply", "wip", "--json"]));
    let apply_s = stdout(&apply_out);
    assert!(apply_s.contains("\"ok\":true"), "{apply_s}");
    assert!(apply_s.contains("\"dropped\":false"), "{apply_s}");
    assert_eq!(read(&ord, "doc.txt"), b"hello wip\n");

    // Real drop --json removes stash.
    let drop_out = ok(ord.run_in_process(["shelve", "drop", "wip", "--json"]));
    let drop_s = stdout(&drop_out);
    assert!(drop_s.contains("\"ok\":true"), "{drop_s}");
    assert!(drop_s.contains("\"dropped\":true"), "{drop_s}");

    // Error envelope on missing stash.
    let missing = ord.run_in_process(["shelve", "show", "wip", "--json"]);
    assert_ne!(missing.status.code(), Some(0));
    let err_s = stderr(&missing);
    assert!(
        err_s.contains("\"schema\":\"ordinality.cli.v1\""),
        "{err_s}"
    );
    assert!(err_s.contains("\"ok\":false"), "{err_s}");
}

#[test]
fn shelve_name_validation_rejects_traversal_and_reserved_names() {
    let ord = OrdHarness::shared("shelve-bad-names");
    init_repo(&ord);
    write(&ord, "f.txt", b"v1\n");
    save(&ord, "base");
    write(&ord, "f.txt", b"v2\n");

    for bad in ["../escape", "a/b", "CON", "nul.txt", ".hidden"] {
        let out = ord.run_in_process(["shelve", "push", bad]);
        assert_ne!(out.status.code(), Some(0), "bad name {bad:?} should fail");
    }
    assert!(!ord.work().join(".ord/escape.json").exists());
}

#[test]
fn shelve_mutating_commands_refuse_active_git_operation_unless_force() {
    let ord = OrdHarness::shared("shelve-git-in-progress");
    ok(ord.run_in_process(["init", "--git"]));
    write(&ord, "f.txt", b"v1\n");
    ok(ord.run_in_process(["save", "-m", "base"]));
    write(&ord, "f.txt", b"v2\n");

    // Simulate an active Git merge in progress.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();

    // Push refused without --force.
    let refused = ord.run_in_process(["shelve", "push", "blocked"]);
    assert_ne!(refused.status.code(), Some(0));
    assert!(
        stderr(&refused).contains("is in progress"),
        "{}",
        stderr(&refused)
    );
    assert_eq!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))),
        "no stashes\n"
    );

    // Push succeeds with --force.
    ok(ord.run_in_process(["shelve", "push", "blocked", "--force"]));
    assert!(stdout(&ok(ord.run_in_process(["shelve", "list"]))).contains("blocked"));

    // Apply, pop, and drop are also refused without --force.
    for cmd in [
        ["shelve", "apply", "blocked"],
        ["shelve", "pop", "blocked"],
        ["shelve", "drop", "blocked"],
    ] {
        let out = ord.run_in_process(cmd);
        assert_ne!(out.status.code(), Some(0), "cmd={cmd:?} should be refused");
        assert!(stderr(&out).contains("is in progress"), "{}", stderr(&out));
    }

    // Drop succeeds with --force.
    ok(ord.run_in_process(["shelve", "drop", "blocked", "--force"]));
    assert_eq!(
        stdout(&ok(ord.run_in_process(["shelve", "list"]))),
        "no stashes\n"
    );
}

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
fn shelve_styling_parity_empty_hint_and_quiet_mode() {
    let ord = OrdHarness::shared("shelve-style-parity");
    init_repo(&ord);
    write(&ord, "f.txt", b"v1\n");
    save(&ord, "base");

    // Empty list emits dim empty-state hint with strip_ansi(colored) == plain.
    let empty_plain = stdout(&ok(ord.run_in_process(["--color=never", "shelve", "list"])));
    let empty_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "shelve",
        "list",
    ])));
    assert_eq!(empty_plain, "no stashes\n");
    assert!(empty_color.contains('\x1b'));
    assert_eq!(strip_ansi(&empty_color), empty_plain);

    write(&ord, "f.txt", b"v2\n");
    write(&ord, "g.txt", b"new\n");
    let push_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "shelve",
        "push",
        "styled-shelf",
        "-m",
        "wip \x1b[31mred\x1b[0m",
    ])));
    assert!(push_color.contains('\x1b'));
    assert!(!push_color.contains("\x1b[31mred"));
    assert!(strip_ansi(&push_color).contains("[styled-shelf]:"));

    // List renders styled names, timestamps, file counts, and matches plain when stripped.
    let list_plain = stdout(&ok(ord.run_in_process([
        "--color=never",
        "--time=utc",
        "shelve",
        "list",
    ])));
    let list_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "--time=utc",
        "shelve",
        "list",
    ])));
    assert!(list_color.contains('\x1b'));
    assert!(!list_plain.contains('\x1b'));
    assert_eq!(strip_ansi(&list_color), list_plain);
    assert!(list_plain.contains("2 files"), "{list_plain}");

    // Show renders styled headers and matches plain when stripped.
    let show_plain = stdout(&ok(ord.run_in_process([
        "--color=never",
        "--time=utc",
        "shelve",
        "show",
        "styled-shelf",
        "--stat",
    ])));
    let show_color = stdout(&ok(ord.run_in_process([
        "--color=always",
        "--time=utc",
        "shelve",
        "show",
        "styled-shelf",
        "--stat",
    ])));
    assert!(show_color.contains('\x1b'));
    assert!(!show_plain.contains('\x1b'));
    assert_eq!(strip_ansi(&show_color), show_plain);
    assert!(
        show_plain.contains("Stash:    stash@{0} (styled-shelf)"),
        "{show_plain}"
    );

    // Quiet mode suppresses human mutation output.
    let drop_quiet = stdout(&ok(ord.run_in_process([
        "--quiet",
        "shelve",
        "drop",
        "styled-shelf",
    ])));
    assert!(drop_quiet.is_empty(), "quiet drop stdout={drop_quiet}");
}
