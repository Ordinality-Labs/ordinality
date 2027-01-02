//! Integration tests verifying `.ord/tree-stats.cache` loading, persistence on
//! non-dry-run mutations, and read-only preservation on `--dry-run` across
//! incremental mutation commands.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::path::PathBuf;

use pqvcs_cli_core::wc::tree::TreeStatsIndex;
use pqvcs_cli_test_support::{
    current_view, init_repo_with_snapshot as init_repo, inspect, load as get, ok_output as ok,
    write_work as write, OrdHarness,
};
use pqvcs_kernel::hash::ObjectId;
use pqvcs_kernel::history::Change;

fn stats_cache_path(ord: &OrdHarness) -> PathBuf {
    ord.work().join(".ord/tree-stats.cache")
}

fn current_wc_tree(ord: &OrdHarness) -> ObjectId {
    inspect(ord, |repo, idx| {
        let view = current_view(repo, idx);
        let change: Change = get(repo, &view.working_copy);
        change.tree
    })
}

fn cache_has_tree(ord: &OrdHarness, tree_id: &ObjectId) -> bool {
    let mut index = TreeStatsIndex::load_from(&stats_cache_path(ord), 65_536);
    index.get(tree_id).is_some()
}

fn remove_stats_cache(ord: &OrdHarness) {
    let path = stats_cache_path(ord);
    if path.exists() {
        fs::remove_file(path).unwrap();
    }
}

#[test]
fn absorb_persists_tree_stats_cache_and_dry_run_leaves_cache_untouched() {
    let ord = OrdHarness::shared("tree-stats-cache-absorb");
    init_repo(&ord);

    write(&ord, "app.txt", b"a1\na2\na3\n");
    write(&ord, "sib/keep.txt", b"keep\n");
    ok(ord.run_in_process(["save", "-m", "commit A"]));

    write(&ord, "app.txt", b"a1\na2\na3\nb1\nb2\nb3\n");
    ok(ord.run_in_process(["save", "-m", "commit B"]));

    write(&ord, "app.txt", b"a1\na2-fixed\na3\nb1\nb2-fixed\nb3\n");
    // Snapshot working copy so @ has the edits, then clear stats cache to test dry-run vs real run.
    ok(ord.run_in_process(["status"]));
    let cache_before_dry = fs::read(stats_cache_path(&ord)).ok();

    ok(ord.run_in_process(["absorb", "--dry-run"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before_dry,
        "absorb --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["absorb"]));
    assert!(
        stats_cache_path(&ord).exists(),
        "absorb must persist newly computed tree stats to .ord/tree-stats.cache"
    );
    let parent_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        parent.tree
    });
    assert!(
        cache_has_tree(&ord, &parent_tree),
        "absorb must persist rewritten target tree stats into .ord/tree-stats.cache"
    );
}

#[test]
fn apply_persists_tree_stats_cache_and_dry_run_leaves_cache_untouched() {
    let ord = OrdHarness::shared("tree-stats-cache-apply");
    init_repo(&ord);

    write(&ord, "target/doc.txt", b"line1\nline2\nline3\n");
    write(&ord, "sib/keep.txt", b"keep\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    let patch_path = ord.work().join("edit.patch");
    fs::write(
        &patch_path,
        b"--- a/target/doc.txt\n+++ b/target/doc.txt\n@@ -1,3 +1,3 @@\n line1\n-line2\n+line2-patched\n line3\n",
    )
    .unwrap();

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["apply", "--dry-run", patch_path.to_str().unwrap()]));
    assert!(
        !stats_cache_path(&ord).exists(),
        "apply --dry-run must not create or modify .ord/tree-stats.cache"
    );

    ok(ord.run_in_process(["apply", patch_path.to_str().unwrap()]));
    let new_tree = current_wc_tree(&ord);
    assert!(
        cache_has_tree(&ord, &new_tree),
        "apply must persist newly patched root stats into .ord/tree-stats.cache"
    );
}

#[test]
fn restore_stash_untrack_split_squash_and_save_wire_tree_stats_cache() {
    let ord = OrdHarness::shared("tree-stats-cache-splice-commands");
    init_repo(&ord);

    // Seed initial committed state with sibling directory and two target files.
    write(&ord, "sib/keep.txt", b"keep\n");
    write(&ord, "a.txt", b"a-v1\n");
    write(&ord, "b.txt", b"b-v1\n");
    write(&ord, ".gitignore", b"ignored.log\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    // 1. Path-scoped save (--dry-run untouched, real run persists).
    write(&ord, "a.txt", b"a-v2\n");
    write(&ord, "b.txt", b"b-v2\n");
    ok(ord.run_in_process(["status"]));
    let cache_before = fs::read(stats_cache_path(&ord)).ok();
    ok(ord.run_in_process(["save", "--dry-run", "-m", "only a", "a.txt"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before,
        "save --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["save", "-m", "only a", "a.txt"]));
    let saved_parent_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        parent.tree
    });
    assert!(
        cache_has_tree(&ord, &saved_parent_tree),
        "path-scoped save must persist spliced tree stats"
    );

    // 2. Non-interactive path-scoped restore (--dry-run untouched, real run persists).
    write(&ord, "a.txt", b"a-dirty\n");
    ok(ord.run_in_process(["status"]));
    let cache_before = fs::read(stats_cache_path(&ord)).ok();
    ok(ord.run_in_process(["restore", "--dry-run", "a.txt"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before,
        "restore --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["restore", "a.txt"]));
    let restored_tree = current_wc_tree(&ord);
    assert!(
        cache_has_tree(&ord, &restored_tree),
        "non-interactive restore <path> must persist spliced tree stats"
    );

    // 3. Path-scoped stash push (--dry-run untouched, real run persists).
    write(&ord, "a.txt", b"a-stash\n");
    ok(ord.run_in_process(["status"]));
    let cache_before = fs::read(stats_cache_path(&ord)).ok();
    ok(ord.run_in_process(["stash", "push", "--dry-run", "a.txt"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before,
        "stash push --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["stash", "push", "a.txt"]));
    let stashed_wc_tree = current_wc_tree(&ord);
    assert!(
        cache_has_tree(&ord, &stashed_wc_tree),
        "path-scoped stash push must persist spliced tree stats"
    );

    // 4. Path-scoped split (--dry-run untouched, real run persists).
    write(&ord, "a.txt", b"a-split\n");
    write(&ord, "b.txt", b"b-split\n");
    ok(ord.run_in_process(["save", "-m", "both a and b"]));
    let cache_before = fs::read(stats_cache_path(&ord)).ok();
    ok(ord.run_in_process(["split", "--dry-run", "-r", "@-", "a.txt"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before,
        "split --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["split", "-r", "@-", "-m", "first part", "a.txt"]));
    let first_split_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let second: Change = get(repo, &wc.parents[0]);
        let first: Change = get(repo, &second.parents[0]);
        first.tree
    });
    assert!(
        cache_has_tree(&ord, &first_split_tree),
        "path-scoped split must persist spliced first-revision tree stats"
    );

    // 5. Path-scoped squash (--dry-run untouched, real run persists).
    write(&ord, "a.txt", b"a-sq\n");
    write(&ord, "b.txt", b"b-sq\n");
    ok(ord.run_in_process(["status"]));
    let cache_before = fs::read(stats_cache_path(&ord)).ok();
    ok(ord.run_in_process(["squash", "--dry-run", "a.txt"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before,
        "squash --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["squash", "a.txt"]));
    let squashed_dest_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let dest: Change = get(repo, &wc.parents[0]);
        dest.tree
    });
    assert!(
        cache_has_tree(&ord, &squashed_dest_tree),
        "path-scoped squash must persist spliced destination tree stats"
    );

    // 6. file untrack (--dry-run untouched, real run persists).
    // Temporarily remove .gitignore rule to track ignored.log, then restore .gitignore.
    write(&ord, ".gitignore", b"");
    write(&ord, "ignored.log", b"log-entry\n");
    ok(ord.run_in_process(["save", "-m", "track ignored.log"]));
    write(&ord, ".gitignore", b"ignored.log\n");
    ok(ord.run_in_process(["status"]));
    let cache_before = fs::read(stats_cache_path(&ord)).ok();
    ok(ord.run_in_process(["file", "untrack", "--dry-run", "ignored.log"]));
    assert_eq!(
        fs::read(stats_cache_path(&ord)).ok(),
        cache_before,
        "file untrack --dry-run must not modify .ord/tree-stats.cache"
    );

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["file", "untrack", "ignored.log"]));
    let untracked_tree = current_wc_tree(&ord);
    assert!(
        cache_has_tree(&ord, &untracked_tree),
        "file untrack must persist spliced tree stats"
    );
}

#[test]
fn abandon_persists_tree_stats_cache_and_dry_run_leaves_cache_untouched() {
    let ord = OrdHarness::shared("tree-stats-cache-abandon");
    init_repo(&ord);

    write(&ord, "sib/keep.txt", b"keep\n");
    write(&ord, "base.txt", b"base\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "drop.txt", b"to abandon\n");
    ok(ord.run_in_process(["save", "-m", "middle"]));

    write(&ord, "child.txt", b"child\n");
    ok(ord.run_in_process(["save", "-m", "child"]));

    // Clear stats cache, run abandon --dry-run on middle commit (@--), and
    // verify .ord/tree-stats.cache is not created or modified.
    remove_stats_cache(&ord);
    ok(ord.run_in_process(["abandon", "--dry-run", "@--"]));
    assert!(
        !stats_cache_path(&ord).exists(),
        "abandon --dry-run must not create or modify .ord/tree-stats.cache"
    );

    ok(ord.run_in_process(["abandon", "@--"]));
    assert!(
        stats_cache_path(&ord).exists(),
        "abandon must persist newly computed tree stats to .ord/tree-stats.cache"
    );
    let replayed_child_tree = inspect(&ord, |repo, idx| {
        let view = current_view(repo, idx);
        let wc: Change = get(repo, &view.working_copy);
        let parent: Change = get(repo, &wc.parents[0]);
        parent.tree
    });
    assert!(
        cache_has_tree(&ord, &replayed_child_tree),
        "abandon must persist replayed descendant tree stats into .ord/tree-stats.cache"
    );
}

#[test]
fn fix_persists_tree_stats_cache_and_dry_run_leaves_cache_untouched() {
    let ord = OrdHarness::shared("tree-stats-cache-fix");
    init_repo(&ord);

    #[cfg(unix)]
    let fmt_cmd = "tr a-z A-Z";
    #[cfg(windows)]
    let fmt_cmd =
        "python -c \"import sys; sys.stdout.buffer.write(sys.stdin.buffer.read().upper())\"";
    ok(ord.run_in_process(["config", "set", "fix.tool.upper.command", fmt_cmd]));
    ok(ord.run_in_process(["config", "set", "fix.tool.upper.patterns", "target.txt"]));

    write(&ord, "sib/keep.txt", b"keep\n");
    ok(ord.run_in_process(["save", "-m", "base"]));

    write(&ord, "target.txt", b"hello\n");
    ok(ord.run_in_process(["status"]));

    remove_stats_cache(&ord);
    ok(ord.run_in_process(["fix", "--dry-run", "-r", "@"]));
    assert!(
        !stats_cache_path(&ord).exists(),
        "fix --dry-run must not create or modify .ord/tree-stats.cache"
    );

    ok(ord.run_in_process(["fix", "-r", "@"]));
    assert!(
        stats_cache_path(&ord).exists(),
        "fix must persist newly computed tree stats to .ord/tree-stats.cache"
    );
    let formatted_tree = current_wc_tree(&ord);
    assert!(
        cache_has_tree(&ord, &formatted_tree),
        "fix must persist formatted revision tree stats into .ord/tree-stats.cache"
    );
}
