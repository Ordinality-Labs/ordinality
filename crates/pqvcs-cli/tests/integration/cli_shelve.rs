//! End-to-end CLI integration tests for unified `ord stash {push, list, show, apply, pop, drop}`,
//! the hidden deprecated `ord shelve` alias, and legacy `.ord/shelves/<name>.json` compatibility.

use std::fs;

use pqvcs_cli::repo::{LockMode, Repo};
use pqvcs_kernel::chunk::{store_file, ChunkerParams};
use pqvcs_kernel::encoding::Canonical;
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

fn object_path(ord: &OrdHarness, id: &ObjectId) -> std::path::PathBuf {
    let hex = hex::encode(id.digest());
    let (shard, rest) = hex.split_at(2);
    ord.work()
        .join(".ord")
        .join("objects")
        .join(id.alg().name())
        .join(shard)
        .join(rest)
}

fn extract_json_str(json: &str, key: &str) -> String {
    let needle = format!("\"{key}\":\"");
    let start = json
        .find(&needle)
        .unwrap_or_else(|| panic!("missing key {key} in {json}"))
        + needle.len();
    let rest = &json[start..];
    let end = rest
        .find('"')
        .unwrap_or_else(|| panic!("unterminated string for {key} in {json}"));
    rest[..end].to_owned()
}

/// Writes a legacy `.ord/shelves/<name>.json` manifest referencing a standalone
/// `shelf_tree` stored in `.ord/objects` (simulating a pre-upgrade repository).
fn write_legacy_shelf(
    ord: &OrdHarness,
    name: &str,
    message: Option<&str>,
    file_name: &[u8],
    file_contents: &[u8],
) -> ObjectId {
    let repo = Repo::open(&ord.work(), LockMode::Write).unwrap();
    let (idx, _) = pqvcs_cli::ops::OpIndex::open(&repo).unwrap();
    let view: View = get(&repo, idx.current_view().unwrap());
    let wc: Change = get(&repo, &view.working_copy);
    let base_change: Change = get(&repo, wc.parents.first().unwrap());
    let base_tree = base_change.tree;

    let blob_id = store_file(
        repo.store(),
        repo.config().hash,
        file_contents,
        &ChunkerParams::default(),
    )
    .unwrap();
    let mut base_entries = get::<Tree>(&repo, &base_tree).entries().to_vec();
    if let Some(existing) = base_entries.iter_mut().find(|e| e.name == file_name) {
        existing.target = blob_id;
    } else {
        base_entries.push(pqvcs_kernel::history::TreeEntry {
            name: file_name.to_vec(),
            kind: EntryKind::File,
            target: blob_id,
        });
        base_entries.sort_by(|a, b| a.name.cmp(&b.name));
    }
    let shelf_tree_obj = Tree::new(base_entries).unwrap();
    let shelf_tree = repo.store().put(&shelf_tree_obj.encode().unwrap()).unwrap();

    let shelves_dir = ord.work().join(".ord/shelves");
    fs::create_dir_all(&shelves_dir).unwrap();
    let msg_field = match message {
        Some(m) => format!("\"message\":\"{m}\","),
        None => String::new(),
    };
    let manifest = format!(
        "{{\"base_tree\":\"{}\",\"created_at\":1700000000000,{msg_field}\"name\":\"{name}\",\"schema\":\"pqvcs/shelf/v1\",\"shelf_tree\":\"{}\"}}\n",
        base_tree.render(),
        shelf_tree.render(),
    );
    fs::write(shelves_dir.join(format!("{name}.json")), manifest).unwrap();
    shelf_tree
}

#[test]
fn stash_unified_named_show_apply_pop_undo_and_verify() {
    let ord = OrdHarness::shared("stash-unified-lifecycle");
    init_repo(&ord);
    write(&ord, "auth.txt", b"line 1\nline 2\nline 3\n");
    save(&ord, "base");
    let saves_before = save_count(&ord);

    // Make uncommitted edits and push to a named signed stash.
    write(&ord, "auth.txt", b"line 1\nline 2 edited\nline 3\n");
    write(&ord, "new_file.txt", b"brand new\n");

    let push_out = ok(ord.run([
        "stash",
        "push",
        "--name",
        "feature-wip",
        "-m",
        "auth refactor",
    ]));
    assert!(
        stdout(&push_out).contains("feature-wip") && stdout(&push_out).contains("auth refactor"),
        "stdout={}",
        stdout(&push_out)
    );

    // Working copy is restored to @-, no new saved revision, no unsigned .ord/shelves/ file.
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2\nline 3\n");
    assert!(!ord.work().join("new_file.txt").exists());
    assert_eq!(save_count(&ord), saves_before);
    assert!(!ord.work().join(".ord/shelves/feature-wip.json").exists());

    // ord verify passes cleanly on signed STASH_PUSH.
    ok(ord.run(["verify"]));

    // ord stash list shows the named stash and message.
    let list_out = ok(ord.run(["stash", "list"]));
    let list_text = stdout(&list_out);
    assert!(list_text.contains("[feature-wip]"), "{list_text}");
    assert!(list_text.contains("auth refactor"), "{list_text}");

    // ord stash show resolves by name and displays the diff and --stat.
    let show_out = ok(ord.run(["stash", "show", "feature-wip"]));
    let show_text = stdout(&show_out);
    assert!(show_text.contains("feature-wip"), "{show_text}");
    assert!(show_text.contains("Message:  auth refactor"), "{show_text}");
    assert!(show_text.contains("+line 2 edited"), "{show_text}");
    assert!(show_text.contains("new_file.txt"), "{show_text}");

    let stat_out = ok(ord.run(["stash", "show", "feature-wip", "--stat"]));
    assert!(
        stdout(&stat_out).contains("auth.txt") && stdout(&stat_out).contains("new_file.txt"),
        "{}",
        stdout(&stat_out)
    );

    // ord stash apply reapplies cleanly while keeping the stash active.
    let apply_out = ok(ord.run(["stash", "apply", "feature-wip"]));
    assert!(
        stdout(&apply_out).contains("applied"),
        "{}",
        stdout(&apply_out)
    );
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2 edited\nline 3\n");
    assert_eq!(read(&ord, "new_file.txt"), b"brand new\n");
    assert!(stdout(&ok(ord.run(["stash", "list"]))).contains("feature-wip"));

    // Undo apply, then pop by name.
    ok(ord.run(["undo"]));
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2\nline 3\n");
    assert!(!ord.work().join("new_file.txt").exists());

    let pop_out = ok(ord.run(["stash", "pop", "feature-wip"]));
    assert!(stdout(&pop_out).contains("popped"), "{}", stdout(&pop_out));
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2 edited\nline 3\n");
    assert_eq!(read(&ord, "new_file.txt"), b"brand new\n");
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");

    // Undo pop restores stash and clean working copy; undo push restores dirty working copy.
    ok(ord.run(["undo"]));
    assert!(stdout(&ok(ord.run(["stash", "list"]))).contains("feature-wip"));
    ok(ord.run(["undo"]));
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
    assert_eq!(read(&ord, "auth.txt"), b"line 1\nline 2 edited\nline 3\n");

    ok(ord.run(["verify"]));
}

#[test]
fn stash_push_path_scoped_and_reapply() {
    let ord = OrdHarness::shared("stash-path-scoped");
    init_repo(&ord);
    write(&ord, "a.txt", b"a-base\n");
    write(&ord, "b.txt", b"b-base\n");
    save(&ord, "base");

    write(&ord, "a.txt", b"a-wip\n");
    write(&ord, "b.txt", b"b-wip\n");

    ok(ord.run(["stash", "push", "--name", "only-a", "a.txt"]));

    // a.txt restored to @-, b.txt kept dirty.
    assert_eq!(read(&ord, "a.txt"), b"a-base\n");
    assert_eq!(read(&ord, "b.txt"), b"b-wip\n");

    // Show displays only a.txt.
    let show_out = ok(ord.run(["stash", "show", "only-a"]));
    let show_text = stdout(&show_out);
    assert!(show_text.contains("a.txt"), "{show_text}");
    assert!(!show_text.contains("b.txt"), "{show_text}");

    // Popping merges a.txt back without losing b.txt's edit.
    ok(ord.run(["stash", "pop", "only-a"]));
    assert_eq!(read(&ord, "a.txt"), b"a-wip\n");
    assert_eq!(read(&ord, "b.txt"), b"b-wip\n");
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
    ok(ord.run(["verify"]));
}

#[test]
fn stash_pop_preserves_entry_on_conflict_and_allows_resolve_then_drop() {
    let ord = OrdHarness::shared("stash-conflict-safe-pop");
    init_repo(&ord);
    write(
        &ord,
        "shared.txt",
        b"line 1\nline 2\nline 3\nline 4\nline 5\n",
    );
    save(&ord, "base");

    // Stash edit on line 1 (non-overlapping with later line 5 edit).
    write(
        &ord,
        "shared.txt",
        b"line 1 from stash\nline 2\nline 3\nline 4\nline 5\n",
    );
    ok(ord.run(["stash", "push", "--name", "clean-stash"]));

    // Advance base with an urgent fix on line 5.
    write(
        &ord,
        "shared.txt",
        b"line 1\nline 2\nline 3\nline 4\nline 5 urgent fix\n",
    );
    save(&ord, "urgent fix");

    // Pop merges non-overlapping edits cleanly and drops the stash.
    let pop_clean = ok(ord.run(["stash", "pop", "clean-stash"]));
    assert!(
        stdout(&pop_clean).contains("popped"),
        "{}",
        stdout(&pop_clean)
    );
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
    assert_eq!(
        read(&ord, "shared.txt"),
        b"line 1 from stash\nline 2\nline 3\nline 4\nline 5 urgent fix\n"
    );
    save(&ord, "after clean merge");

    // Now create an overlapping stash on line 1.
    write(
        &ord,
        "shared.txt",
        b"line 1 stash conflict\nline 2\nline 3\nline 4\nline 5 urgent fix\n",
    );
    ok(ord.run(["stash", "push", "--name", "conflict-stash"]));

    // Modify line 1 differently and save.
    write(
        &ord,
        "shared.txt",
        b"line 1 main conflict\nline 2\nline 3\nline 4\nline 5 urgent fix\n",
    );
    save(&ord, "diverge line 1");

    // Pop encounters a conflict: keeps the stash active and records EntryKind::Conflict.
    let pop_conflict = ok(ord.run(["stash", "pop", "conflict-stash"]));
    let pop_text = stdout(&pop_conflict);
    assert!(pop_text.contains("conflicts in 1 path"), "{pop_text}");
    assert!(pop_text.contains("shared.txt"), "{pop_text}");
    assert!(pop_text.contains("kept stash@{0}"), "{pop_text}");
    assert!(stdout(&ok(ord.run(["stash", "list"]))).contains("conflict-stash"));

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
    let resolve_list = ok(ord.run(["resolve", "--list"]));
    assert!(
        stdout(&resolve_list).contains("shared.txt"),
        "{}",
        stdout(&resolve_list)
    );
    ok(ord.run(["resolve", "--take", "current", "shared.txt"]));
    assert_eq!(
        read(&ord, "shared.txt"),
        b"line 1 main conflict\nline 2\nline 3\nline 4\nline 5 urgent fix\n"
    );

    // Drop the preserved stash after resolving; verify passes.
    ok(ord.run(["stash", "drop", "conflict-stash"]));
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
    ok(ord.run(["verify"]));
}

#[test]
fn deprecated_shelve_alias_routes_to_stash_with_stderr_notice() {
    let ord = OrdHarness::shared("shelve-deprecated-alias");
    init_repo(&ord);
    write(&ord, "app.txt", b"v1\n");
    save(&ord, "base");

    write(&ord, "app.txt", b"v2\n");
    let push_out = ok(ord.run(["shelve", "push", "my-shelf", "-m", "from alias"]));
    assert!(
        stderr(&push_out).contains("'ord shelve' is deprecated"),
        "expected deprecation notice on stderr, got: {}",
        stderr(&push_out)
    );
    assert!(!ord.work().join(".ord/shelves/my-shelf.json").exists());

    // Entry pushed via `ord shelve` is visible in `ord stash list` and `ord stash show`.
    let stash_list = ok(ord.run(["stash", "list"]));
    assert!(
        stdout(&stash_list).contains("[my-shelf]") && stdout(&stash_list).contains("from alias"),
        "{}",
        stdout(&stash_list)
    );

    let shelve_list = ok(ord.run(["shelve", "list"]));
    assert!(stderr(&shelve_list).contains("'ord shelve' is deprecated"));
    assert!(stdout(&shelve_list).contains("[my-shelf]"));

    let shelve_show = ok(ord.run(["shelve", "show", "my-shelf"]));
    assert!(stderr(&shelve_show).contains("'ord shelve' is deprecated"));
    assert!(stdout(&shelve_show).contains("+v2"));

    // Pop via `ord shelve pop` records a signed STASH_POP op reversible by `ord undo`.
    let shelve_pop = ok(ord.run(["shelve", "pop", "my-shelf"]));
    assert!(stderr(&shelve_pop).contains("'ord shelve' is deprecated"));
    assert_eq!(read(&ord, "app.txt"), b"v2\n");
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");

    ok(ord.run(["undo"]));
    assert!(stdout(&ok(ord.run(["stash", "list"]))).contains("[my-shelf]"));
    ok(ord.run(["shelve", "drop", "my-shelf"]));
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
    ok(ord.run(["undo"]));
    assert!(stdout(&ok(ord.run(["stash", "list"]))).contains("[my-shelf]"));
    ok(ord.run(["verify"]));
}

#[test]
fn legacy_shelves_survive_gc_and_can_be_listed_shown_applied_popped_and_dropped() {
    let ord = OrdHarness::new("legacy-shelves-compat");
    init_repo(&ord);
    write(&ord, "a.txt", b"a-v1\n");
    write(&ord, "b.txt", b"b-v1\n");
    save(&ord, "base");

    let keep_tree = write_legacy_shelf(
        &ord,
        "keep-me",
        Some("legacy keep"),
        b"a.txt",
        b"a-shelved-1\n",
    );
    let drop_tree = write_legacy_shelf(&ord, "drop-me", None, b"a.txt", b"a-shelved-2\n");

    // Run GC while legacy shelves exist: their shelf_tree objects must remain readable.
    ok(ord.run(["gc", "--force"]));
    {
        let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
        assert!(
            repo.store().get(&keep_tree).is_ok(),
            "active legacy shelf_tree must survive ord gc"
        );
    }

    // ord stash list surfaces legacy shelves in human and JSON output.
    let list_out = ok(ord.run(["stash", "list"]));
    assert!(
        stdout(&list_out).contains("keep-me") && stdout(&list_out).contains("[legacy shelf]"),
        "{}",
        stdout(&list_out)
    );
    let list_json = ok(ord.run(["stash", "list", "--json"]));
    assert!(
        stdout(&list_json).contains("\"legacy_shelves\"")
            && stdout(&list_json).contains("\"name\":\"keep-me\""),
        "{}",
        stdout(&list_json)
    );

    // ord stash show inspects the legacy shelf diff.
    let show_out = ok(ord.run(["stash", "show", "keep-me"]));
    assert!(
        stdout(&show_out).contains("+a-shelved-1"),
        "{}",
        stdout(&show_out)
    );

    // ord stash apply reapplies the legacy shelf without deleting it.
    ok(ord.run(["stash", "apply", "keep-me"]));
    assert_eq!(read(&ord, "a.txt"), b"a-shelved-1\n");
    assert!(ord.work().join(".ord/shelves/keep-me.json").is_file());

    // Undo apply, then pop the legacy shelf cleanly (removes legacy manifest).
    ok(ord.run(["undo"]));
    assert_eq!(read(&ord, "a.txt"), b"a-v1\n");
    ok(ord.run(["stash", "pop", "keep-me"]));
    assert_eq!(read(&ord, "a.txt"), b"a-shelved-1\n");
    assert!(!ord.work().join(".ord/shelves/keep-me.json").exists());

    // Drop the second legacy shelf and verify ord gc reclaims its standalone tree.
    let drop_loose_path = object_path(&ord, &drop_tree);
    ok(ord.run(["stash", "drop", "drop-me"]));
    assert!(!ord.work().join(".ord/shelves/drop-me.json").exists());
    let gc_out = ok(ord.run(["gc", "--force", "--json"]));
    assert!(
        !drop_loose_path.exists(),
        "dropped legacy shelf_tree should be reclaimed by ord gc; gc={}",
        stdout(&gc_out)
    );
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    assert!(repo.store().get(&drop_tree).is_err());
    ok(ord.run(["verify"]));
}

#[test]
fn legacy_damaged_or_unknown_version_manifest_errors_with_path() {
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
        vec!["stash", "list"],
        vec!["stash", "show", "future"],
        vec!["stash", "apply", "future"],
        vec!["stash", "pop", "future"],
        vec!["gc"],
    ] {
        let out = ord.run(&cmd);
        assert_ne!(out.status.code(), Some(0), "cmd={cmd:?} should fail");
        let err = stderr(&out);
        assert!(err.contains("future.json"), "cmd={cmd:?} err={err}");
        assert!(err.contains("pqvcs/shelf/v99"), "cmd={cmd:?} err={err}");
    }

    // Replace with damaged JSON.
    fs::remove_file(&unknown_path).unwrap();
    let broken_path = shelves_dir.join("broken.json");
    fs::write(&broken_path, b"{corrupt").unwrap();
    let out = ord.run(["stash", "list"]);
    assert_ne!(out.status.code(), Some(0));
    let err = stderr(&out);
    assert!(err.contains("broken.json"), "err={err}");
}

#[test]
fn stash_json_envelope_all_subcommands_and_dry_run() {
    let ord = OrdHarness::shared("stash-json-dry-run");
    init_repo(&ord);
    write(&ord, "doc.txt", b"hello\n");
    save(&ord, "base");
    write(&ord, "doc.txt", b"hello wip\n");

    let ops_before = inspect(&ord, |_, idx| idx.ops().len());

    // push --dry-run --json makes zero mutations.
    let dry_push = ok(ord.run([
        "stash",
        "push",
        "--name",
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
    assert!(
        dry_push_s.contains("\"command\":\"stash push\""),
        "{dry_push_s}"
    );
    assert!(dry_push_s.contains("\"ok\":true"), "{dry_push_s}");
    assert!(dry_push_s.contains("\"dry_run\":true"), "{dry_push_s}");
    assert_eq!(read(&ord, "doc.txt"), b"hello wip\n");
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_before);

    // Real push --json.
    let push_out = ok(ord.run(["stash", "push", "--name", "wip", "-m", "draft", "--json"]));
    let push_s = stdout(&push_out);
    assert!(push_s.contains("\"command\":\"stash push\""), "{push_s}");
    assert!(push_s.contains("\"dry_run\":false"), "{push_s}");
    let op_id = extract_json_str(&push_s, "op_id");

    // list --json.
    let list_out = ok(ord.run(["stash", "list", "--json"]));
    let list_s = stdout(&list_out);
    assert!(list_s.contains("\"command\":\"stash list\""), "{list_s}");
    assert!(list_s.contains("\"name\":\"wip\""), "{list_s}");

    // show --json (resolving by op_id prefix).
    let op_prefix = &op_id[..16];
    let show_out = ok(ord.run(["stash", "show", op_prefix, "--json"]));
    let show_s = stdout(&show_out);
    assert!(show_s.contains("\"command\":\"stash show\""), "{show_s}");
    assert!(show_s.contains("\"files\":["), "{show_s}");

    // apply --dry-run --json makes zero mutations.
    let ops_after_push = inspect(&ord, |_, idx| idx.ops().len());
    let dry_apply = ok(ord.run(["stash", "apply", "wip", "--dry-run", "--json"]));
    let dry_apply_s = stdout(&dry_apply);
    assert!(
        dry_apply_s.contains("\"command\":\"stash apply\""),
        "{dry_apply_s}"
    );
    assert!(dry_apply_s.contains("\"dry_run\":true"), "{dry_apply_s}");
    assert_eq!(read(&ord, "doc.txt"), b"hello\n");
    assert_eq!(inspect(&ord, |_, idx| idx.ops().len()), ops_after_push);

    // pop --dry-run --json makes zero mutations.
    let dry_pop = ok(ord.run(["stash", "pop", "wip", "--dry-run", "--json"]));
    let dry_pop_s = stdout(&dry_pop);
    assert!(
        dry_pop_s.contains("\"command\":\"stash pop\""),
        "{dry_pop_s}"
    );
    assert!(dry_pop_s.contains("\"would_drop\":true"), "{dry_pop_s}");

    // drop --dry-run --json makes zero mutations.
    let dry_drop = ok(ord.run(["stash", "drop", "wip", "--dry-run", "--json"]));
    let dry_drop_s = stdout(&dry_drop);
    assert!(
        dry_drop_s.contains("\"command\":\"stash drop\""),
        "{dry_drop_s}"
    );
    assert!(dry_drop_s.contains("\"dropped\":false"), "{dry_drop_s}");

    // Real apply --json keeps stash.
    let apply_out = ok(ord.run(["stash", "apply", "wip", "--json"]));
    let apply_s = stdout(&apply_out);
    assert!(apply_s.contains("\"command\":\"stash apply\""), "{apply_s}");
    assert!(apply_s.contains("\"dropped\":false"), "{apply_s}");
    assert_eq!(read(&ord, "doc.txt"), b"hello wip\n");

    // Real drop --json removes stash.
    let drop_out = ok(ord.run(["stash", "drop", "wip", "--json"]));
    let drop_s = stdout(&drop_out);
    assert!(drop_s.contains("\"command\":\"stash drop\""), "{drop_s}");
    assert!(drop_s.contains("\"dropped\":true"), "{drop_s}");

    // Error envelope on missing stash.
    let missing = ord.run(["stash", "show", "wip", "--json"]);
    assert_ne!(missing.status.code(), Some(0));
    let err_s = stderr(&missing);
    assert!(
        err_s.contains("\"schema\":\"ordinality.cli.v1\""),
        "{err_s}"
    );
    assert!(err_s.contains("\"command\":\"stash show\""), "{err_s}");
    assert!(err_s.contains("\"ok\":false"), "{err_s}");
    assert!(err_s.contains("\"kind\":\"stash_error\""), "{err_s}");
}

#[test]
fn stash_name_validation_rejects_traversal_and_reserved_names() {
    let ord = OrdHarness::shared("stash-bad-names");
    init_repo(&ord);
    write(&ord, "f.txt", b"v1\n");
    save(&ord, "base");
    write(&ord, "f.txt", b"v2\n");

    for bad in ["../escape", "a/b", "CON", "nul.txt", ".hidden"] {
        let out = ord.run(["stash", "push", "--name", bad]);
        assert_ne!(out.status.code(), Some(0), "bad name {bad:?} should fail");
    }
    assert!(!ord.work().join(".ord/escape.json").exists());
}

#[test]
fn stash_mutating_commands_refuse_active_git_operation_unless_force() {
    let ord = OrdHarness::new("stash-git-in-progress");
    ok(ord.run(["init", "--git"]));
    write(&ord, "f.txt", b"v1\n");
    ok(ord.run(["save", "-m", "base"]));
    write(&ord, "f.txt", b"v2\n");

    // Simulate an active Git merge in progress.
    fs::write(
        ord.work().join(".git/MERGE_HEAD"),
        b"0123456789abcdef0123456789abcdef01234567\n",
    )
    .unwrap();

    // Push refused without --force.
    let refused = ord.run(["stash", "push", "--name", "blocked"]);
    assert_ne!(refused.status.code(), Some(0));
    assert!(
        stderr(&refused).contains("is in progress"),
        "{}",
        stderr(&refused)
    );

    // Push succeeds with --force.
    ok(ord.run(["stash", "push", "--name", "blocked", "--force"]));

    // Apply, pop, and drop are also refused without --force.
    for cmd in [
        ["stash", "apply", "blocked"],
        ["stash", "pop", "blocked"],
        ["stash", "drop", "blocked"],
    ] {
        let out = ord.run(cmd);
        assert_ne!(out.status.code(), Some(0), "cmd={cmd:?} should be refused");
        assert!(stderr(&out).contains("is in progress"), "{}", stderr(&out));
    }

    // Drop succeeds with --force.
    ok(ord.run(["stash", "drop", "blocked", "--force"]));
    assert_eq!(stdout(&ok(ord.run(["stash", "list"]))).trim(), "no stashes");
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
    let empty_plain_out = ok(ord.run(["--color=never", "shelve", "list"]));
    let empty_plain = stdout(&empty_plain_out);
    assert!(stderr(&empty_plain_out).contains("'ord shelve' is deprecated"));
    let empty_color = stdout(&ok(ord.run(["--color=always", "shelve", "list"])));
    assert_eq!(empty_plain, "no stashes\n");
    assert!(empty_color.contains('\x1b'));
    assert_eq!(strip_ansi(&empty_color), empty_plain);

    write(&ord, "f.txt", b"v2\n");
    write(&ord, "g.txt", b"new\n");
    let push_color = stdout(&ok(ord.run([
        "--color=always",
        "shelve",
        "push",
        "styled-shelf",
        "-m",
        "wip \x1b[31mred\x1b[0m",
    ])));
    assert!(push_color.contains('\x1b'));
    assert!(!push_color.contains("\x1b[31mred"));
    assert!(
        strip_ansi(&push_color).contains("(styled-shelf):"),
        "{}",
        strip_ansi(&push_color)
    );

    // List renders styled names, timestamps, file counts, and matches plain when stripped.
    let list_plain = stdout(&ok(ord.run([
        "--color=never",
        "--time=utc",
        "shelve",
        "list",
    ])));
    let list_color = stdout(&ok(ord.run([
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
    let show_plain = stdout(&ok(ord.run([
        "--color=never",
        "--time=utc",
        "shelve",
        "show",
        "styled-shelf",
        "--stat",
    ])));
    let show_color = stdout(&ok(ord.run([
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
    let drop_quiet = stdout(&ok(ord.run(["--quiet", "shelve", "drop", "styled-shelf"])));
    assert!(drop_quiet.is_empty(), "quiet drop stdout={drop_quiet}");
}
