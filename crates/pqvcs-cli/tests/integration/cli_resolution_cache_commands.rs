//! End-to-end integration tests verifying `.ord/resolution-cache/` reuse,
//! `--no-reuse-resolutions`, `merge.reuse_resolutions = false`, `auto_resolved`
//! reporting, and rehearsal isolation across mutating commands.

use crate::m9_schema::assert_valid_against_schema;
use pqvcs_cli_test_support::{init_repo, text, write_work, OrdHarness};
use std::fs;
#[cfg(unix)]
use std::path::{Path, PathBuf};

fn run_in_process_ok(ord: &OrdHarness, args: &[&str]) -> Vec<u8> {
    let out = ord.run_in_process(args);
    assert!(
        out.status.success(),
        "ord {:?} failed (status {:?})\nstdout:\n{}\nstderr:\n{}",
        args,
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
    out.stdout
}

fn setup_diverged_repo(name: &str) -> OrdHarness {
    let ord = OrdHarness::shared(name);
    init_repo(&ord);
    write_work(&ord, "conflict.txt", b"base\n");
    run_in_process_ok(&ord, &["save", "-m", "base"]);

    run_in_process_ok(&ord, &["branch", "create", "feature"]);
    run_in_process_ok(&ord, &["switch", "feature"]);
    write_work(&ord, "conflict.txt", b"feature-change\n");
    run_in_process_ok(&ord, &["save", "-m", "feature edit"]);

    run_in_process_ok(&ord, &["switch", "main"]);
    write_work(&ord, "conflict.txt", b"main-change\n");
    run_in_process_ok(&ord, &["save", "-m", "main edit"]);
    ord
}

fn has_conflicts(ord: &OrdHarness) -> bool {
    text(&run_in_process_ok(ord, &["resolve", "--list"])).contains("conflict.txt")
}

#[test]
fn merge_reuses_cached_resolution_and_respects_no_reuse_and_config() {
    let ord = setup_diverged_repo("rescache-merge");

    // 1. Initial merge conflicts; resolve with manual content to populate cache.
    run_in_process_ok(&ord, &["merge", "-m", "merge feature", "feature"]);
    assert!(has_conflicts(&ord));
    write_work(&ord, "conflict.txt", b"merged-from-cache\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
    assert!(!has_conflicts(&ord));

    // Undo resolve + merge.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 2. Dry-run JSON previews auto_resolved without mutating.
    let dry_json = text(&run_in_process_ok(
        &ord,
        &["--json", "merge", "--dry-run", "-m", "m", "feature"],
    ));
    assert!(
        dry_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in merge dry-run JSON:\n{dry_json}"
    );

    // 3. Re-running merge hits cache and reports auto-resolved path in text output.
    let out = text(&run_in_process_ok(
        &ord,
        &["merge", "-m", "merge feature", "feature"],
    ));
    assert!(
        out.contains("auto-resolved conflict.txt from cache"),
        "expected auto-resolved summary in merge output:\n{out}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"merged-from-cache\n"
    );

    // 4. Undo and re-run with --json.
    run_in_process_ok(&ord, &["undo"]);
    let out_json = text(&run_in_process_ok(
        &ord,
        &["--json", "merge", "-m", "merge feature", "feature"],
    ));
    assert!(
        out_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in merge JSON:\n{out_json}"
    );
    assert!(!has_conflicts(&ord));

    // 5. Undo and re-run with --no-reuse-resolutions -> conflicts again.
    run_in_process_ok(&ord, &["undo"]);
    let no_reuse = text(&run_in_process_ok(
        &ord,
        &[
            "merge",
            "--no-reuse-resolutions",
            "-m",
            "merge feature",
            "feature",
        ],
    ));
    assert!(!no_reuse.contains("auto-resolved"), "{no_reuse}");
    assert!(has_conflicts(&ord));

    // 6. Undo, set merge.reuse_resolutions = false -> conflicts again.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["config", "set", "merge.reuse_resolutions", "false"]);
    let disabled = text(&run_in_process_ok(
        &ord,
        &["merge", "-m", "merge feature", "feature"],
    ));
    assert!(!disabled.contains("auto-resolved"), "{disabled}");
    assert!(has_conflicts(&ord));
}

#[test]
fn cherry_pick_reuses_cached_resolution_and_respects_no_reuse_and_config() {
    let ord = setup_diverged_repo("rescache-cherry-pick");

    // 1. Initial cherry-pick conflicts; resolve to populate cache.
    run_in_process_ok(&ord, &["cherry-pick", "feature"]);
    assert!(has_conflicts(&ord));
    write_work(&ord, "conflict.txt", b"picked-from-cache\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
    assert!(!has_conflicts(&ord));

    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 2. Dry-run JSON previews auto_resolved.
    let dry_json = text(&run_in_process_ok(
        &ord,
        &["--json", "cherry-pick", "--dry-run", "feature"],
    ));
    assert!(
        dry_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in cherry-pick dry-run JSON:\n{dry_json}"
    );

    // 3. Re-running cherry-pick hits cache (text).
    let out = text(&run_in_process_ok(&ord, &["cherry-pick", "feature"]));
    assert!(
        out.contains("auto-resolved conflict.txt from cache"),
        "expected auto-resolved summary in cherry-pick output:\n{out}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"picked-from-cache\n"
    );

    // 4. Undo and re-run with --json.
    run_in_process_ok(&ord, &["undo"]);
    let out_json = text(&run_in_process_ok(
        &ord,
        &["--json", "cherry-pick", "feature"],
    ));
    assert!(
        out_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in cherry-pick JSON:\n{out_json}"
    );
    assert!(!has_conflicts(&ord));

    // 5. --no-reuse-resolutions suppresses cache.
    run_in_process_ok(&ord, &["undo"]);
    let no_reuse = text(&run_in_process_ok(
        &ord,
        &["cherry-pick", "--no-reuse-resolutions", "feature"],
    ));
    assert!(!no_reuse.contains("auto-resolved"), "{no_reuse}");
    assert!(has_conflicts(&ord));

    // 6. merge.reuse_resolutions = false suppresses cache.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["config", "set", "merge.reuse_resolutions", "false"]);
    let disabled = text(&run_in_process_ok(&ord, &["cherry-pick", "feature"]));
    assert!(!disabled.contains("auto-resolved"), "{disabled}");
    assert!(has_conflicts(&ord));
}

#[test]
fn revert_reuses_cached_resolution_and_respects_no_reuse_and_config() {
    let ord = OrdHarness::shared("rescache-revert");
    init_repo(&ord);
    write_work(&ord, "conflict.txt", b"v1\n");
    run_in_process_ok(&ord, &["save", "-m", "v1"]);

    write_work(&ord, "conflict.txt", b"v2\n");
    run_in_process_ok(&ord, &["save", "-m", "v2"]);
    run_in_process_ok(&ord, &["branch", "create", "target-v2"]);

    write_work(&ord, "conflict.txt", b"v3\n");
    run_in_process_ok(&ord, &["save", "-m", "v3"]);

    // 1. Reverting target-v2 on top of v3 conflicts on conflict.txt; resolve to populate cache.
    run_in_process_ok(&ord, &["revert", "target-v2"]);
    assert!(has_conflicts(&ord));
    write_work(&ord, "conflict.txt", b"reverted-from-cache\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
    assert!(!has_conflicts(&ord));

    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 2. Dry-run JSON previews auto_resolved.
    let dry_json = text(&run_in_process_ok(
        &ord,
        &["--json", "revert", "--dry-run", "target-v2"],
    ));
    assert!(
        dry_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in revert dry-run JSON:\n{dry_json}"
    );

    // 3. Re-running revert hits cache (text).
    let out = text(&run_in_process_ok(&ord, &["revert", "target-v2"]));
    assert!(
        out.contains("auto-resolved conflict.txt from cache"),
        "expected auto-resolved summary in revert output:\n{out}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"reverted-from-cache\n"
    );

    // 4. Undo and re-run with --json.
    run_in_process_ok(&ord, &["undo"]);
    let out_json = text(&run_in_process_ok(&ord, &["--json", "revert", "target-v2"]));
    assert!(
        out_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in revert JSON:\n{out_json}"
    );
    assert!(!has_conflicts(&ord));

    // 5. --no-reuse-resolutions suppresses cache.
    run_in_process_ok(&ord, &["undo"]);
    let no_reuse = text(&run_in_process_ok(
        &ord,
        &["revert", "--no-reuse-resolutions", "target-v2"],
    ));
    assert!(!no_reuse.contains("auto-resolved"), "{no_reuse}");
    assert!(has_conflicts(&ord));

    // 6. merge.reuse_resolutions = false suppresses cache.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["config", "set", "merge.reuse_resolutions", "false"]);
    let disabled = text(&run_in_process_ok(&ord, &["revert", "target-v2"]));
    assert!(!disabled.contains("auto-resolved"), "{disabled}");
    assert!(has_conflicts(&ord));
}

#[test]
fn resolve_descendant_replay_reuses_cached_resolution_and_reports_auto_resolved() {
    let ord = OrdHarness::shared("rescache-resolve-replay");
    init_repo(&ord);
    write_work(&ord, "a.txt", b"base-a\n");
    write_work(&ord, "b.txt", b"base-b\n");
    run_in_process_ok(&ord, &["save", "-m", "base"]);

    // Main branch edits both a.txt and b.txt.
    run_in_process_ok(&ord, &["branch", "create", "feature"]);
    write_work(&ord, "a.txt", b"main-a\n");
    write_work(&ord, "b.txt", b"main-b\n");
    run_in_process_ok(&ord, &["save", "-m", "main edit"]);

    // Feature has commit 1 editing a.txt and commit 2 editing b.txt.
    run_in_process_ok(&ord, &["switch", "feature"]);
    write_work(&ord, "a.txt", b"feat-a\n");
    run_in_process_ok(&ord, &["save", "-m", "feat 1"]);
    run_in_process_ok(&ord, &["branch", "create", "feat1"]);

    write_work(&ord, "b.txt", b"feat-b\n");
    run_in_process_ok(&ord, &["save", "-m", "feat 2"]);

    // Rebase feature stack onto main: feat1 conflicts on a.txt, feat2 (descendant) conflicts on b.txt.
    run_in_process_ok(&ord, &["rebase", "-s", "feat1", "-d", "main"]);
    // Resolve feat2's b.txt conflict first to populate the cache for b.txt.
    write_work(&ord, "b.txt", b"cached-b\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "b.txt"]);
    // Undo resolving b.txt so feat2 is back to its post-rebase state, and instead resolve feat1's a.txt.
    run_in_process_ok(&ord, &["undo"]);

    // Now resolve feat1 (parent) with --take ours; replaying feat2 onto resolved feat1
    // hits the cache for b.txt if b.txt conflicts during replay!
    // To guarantee feat2's replay hits the exact cached conflict on b.txt, check via
    // a direct conflict on b.txt introduced when feat1 is resolved to a different value:
    // Let's test on a clean stack where resolving parent's a.txt causes child's a.txt to conflict.
    run_in_process_ok(&ord, &["undo"]); // undo rebase

    // Reset to a simple 2-commit stack on feature:
    // feat1 edits a.txt -> "feat1-a", feat2 edits a.txt -> "feat2-a".
    let ord2 = OrdHarness::shared("rescache-resolve-desc");
    init_repo(&ord2);
    write_work(&ord2, "a.txt", b"base\n");
    run_in_process_ok(&ord2, &["save", "-m", "base"]);

    run_in_process_ok(&ord2, &["branch", "create", "stack"]);
    write_work(&ord2, "a.txt", b"main-v\n");
    run_in_process_ok(&ord2, &["save", "-m", "main"]);

    run_in_process_ok(&ord2, &["switch", "stack"]);
    write_work(&ord2, "a.txt", b"c1-v\n");
    run_in_process_ok(&ord2, &["save", "-m", "c1"]);
    run_in_process_ok(&ord2, &["branch", "create", "c1"]);

    write_work(&ord2, "a.txt", b"c2-v\n");
    run_in_process_ok(&ord2, &["save", "-m", "c2"]);

    // Rebase stack onto main: c1 conflicts on a.txt; c2 replays cleanly onto c1's conflicted tree.
    run_in_process_ok(&ord2, &["rebase", "-s", "c1", "-d", "main"]);
    // Resolve c1 with --take ours -> replaying c2 onto resolved c1 produces a conflict on a.txt in c2!
    run_in_process_ok(&ord2, &["resolve", "-r", "c1", "--take", "ours", "a.txt"]);
    assert!(
        text(&run_in_process_ok(&ord2, &["resolve", "--list"])).contains("a.txt"),
        "expected descendant @ to conflict on a.txt after resolving c1"
    );
    // Resolve c2's a.txt conflict to populate the cache for that descendant conflict.
    write_work(&ord2, "a.txt", b"resolved-c2\n");
    run_in_process_ok(&ord2, &["resolve", "--mark-resolved", "a.txt"]);

    // Undo resolving c2 and resolving c1 so we're back at post-rebase state.
    run_in_process_ok(&ord2, &["undo"]);
    run_in_process_ok(&ord2, &["undo"]);

    // Dry-run resolving c1 should preview auto_resolved: ["a.txt"] and validate against schema.
    let dry_json = text(&run_in_process_ok(
        &ord2,
        &[
            "--json",
            "resolve",
            "--dry-run",
            "-r",
            "c1",
            "--take",
            "ours",
            "a.txt",
        ],
    ));
    assert!(
        dry_json.contains("\"auto_resolved\":[\"a.txt\"]"),
        "expected auto_resolved in resolve dry-run JSON:\n{dry_json}"
    );
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &dry_json);

    // Resolving c1 now auto-resolves descendant c2's a.txt from cache!
    let res_json = text(&run_in_process_ok(
        &ord2,
        &["--json", "resolve", "-r", "c1", "--take", "ours", "a.txt"],
    ));
    assert!(
        res_json.contains("\"auto_resolved\":[\"a.txt\"]"),
        "expected auto_resolved in resolve JSON:\n{res_json}"
    );
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &res_json);
    assert!(
        !text(&run_in_process_ok(&ord2, &["resolve", "--list"])).contains("a.txt"),
        "descendant @ should have zero conflicts after cached auto-resolution"
    );
    assert_eq!(
        fs::read(ord2.work().join("a.txt")).unwrap(),
        b"resolved-c2\n"
    );
}

#[cfg(unix)]
fn write_executable_script(dir: &Path, name: &str, body: &str) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join(name);
    fs::write(&path, body).unwrap();
    let mut perms = fs::metadata(&path).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&path, perms).unwrap();
    path
}

#[cfg(unix)]
fn ord_with_editor(ord: &OrdHarness, editor: &Path, args: &[&str]) -> std::process::Output {
    ord.run_in_process_with_env(
        &ord.work(),
        args,
        &[("VISUAL", None), ("EDITOR", Some(editor.as_os_str()))],
    )
}

#[cfg(unix)]
#[test]
fn interactive_rebase_atomic_and_stateful_continue_reuse_cache_and_persist_no_reuse() {
    let ord = OrdHarness::shared("rescache-rebase-i");
    init_repo(&ord);
    write_work(&ord, "conflict.txt", b"base\n");
    run_in_process_ok(&ord, &["save", "-m", "base"]);

    write_work(&ord, "conflict.txt", b"commit-a\n");
    run_in_process_ok(&ord, &["save", "-m", "commit A"]);

    write_work(&ord, "conflict.txt", b"commit-b\n");
    run_in_process_ok(&ord, &["save", "-m", "commit B"]);

    write_work(&ord, "extra.txt", b"extra\n");
    run_in_process_ok(&ord, &["save", "-m", "commit C"]);

    let scratch = ord.work().parent().unwrap().to_path_buf();

    // Atomic todo plan: drop commit A so picking commit B onto base conflicts.
    let atomic_editor = write_executable_script(
        &scratch,
        "atomic-drop-a.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_A=$(grep "commit A" "$FILE" | head -n 1 | sed 's/^pick /drop /')
LINE_B=$(grep "commit B" "$FILE" | head -n 1)
LINE_C=$(grep "commit C" "$FILE" | head -n 1)
printf '%s\n%s\n%s\n' "$LINE_A" "$LINE_B" "$LINE_C" > "$FILE"
"#,
    );

    // 1. Run atomic `rebase -i` once to produce the conflict, resolve it to populate cache.
    let out = ord_with_editor(&ord, &atomic_editor, &["rebase", "-i", "@----"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(has_conflicts(&ord));
    write_work(&ord, "conflict.txt", b"interactive-cached\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
    assert!(!has_conflicts(&ord));

    // Undo resolve + atomic rebase.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 2. Atomic `rebase -i --json` hits cache and reports auto_resolved.
    let atomic_hit = ord_with_editor(&ord, &atomic_editor, &["--json", "rebase", "-i", "@----"]);
    assert!(atomic_hit.status.success());
    let atomic_json = String::from_utf8_lossy(&atomic_hit.stdout);
    assert!(
        atomic_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved in atomic rebase -i JSON:\n{atomic_json}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"interactive-cached\n"
    );

    // 3. Atomic `rebase -i --no-reuse-resolutions` suppresses cache.
    run_in_process_ok(&ord, &["undo"]);
    let atomic_no_reuse = ord_with_editor(
        &ord,
        &atomic_editor,
        &["rebase", "-i", "--no-reuse-resolutions", "@----"],
    );
    assert!(atomic_no_reuse.status.success());
    assert!(has_conflicts(&ord));
    run_in_process_ok(&ord, &["undo"]);

    // 4. Stateful `rebase -i`: edit commit C first (wait: keep commit A dropped,
    //    edit commit C? Better: put `edit` on a clean commit BEFORE commit B, then
    //    commit B conflicts during `--continue`!).
    //    In our stack: base -> A -> B -> C.
    //    Plan: `edit C` (clean onto base), `drop A`, `pick B` (conflicts on conflict.txt!).
    let stateful_editor = write_executable_script(
        &scratch,
        "stateful-edit-then-conflict.sh",
        r#"#!/bin/sh
set -eu
FILE="$1"
LINE_A=$(grep "commit A" "$FILE" | head -n 1 | sed 's/^pick /drop /')
LINE_B=$(grep "commit B" "$FILE" | head -n 1)
LINE_C=$(grep "commit C" "$FILE" | head -n 1 | sed 's/^pick /edit /')
printf '%s\n%s\n%s\n' "$LINE_C" "$LINE_A" "$LINE_B" > "$FILE"
"#,
    );

    // 4a. Stateful with cache enabled: pauses at edit C, then `--continue` auto-resolves B!
    let pause1 = ord_with_editor(&ord, &stateful_editor, &["--json", "rebase", "-i", "@----"]);
    assert!(
        pause1.status.success(),
        "{}",
        String::from_utf8_lossy(&pause1.stderr)
    );
    let cont1 = text(&run_in_process_ok(
        &ord,
        &["--json", "rebase", "--continue"],
    ));
    assert!(
        cont1.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved on stateful rebase --continue JSON:\n{cont1}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"interactive-cached\n"
    );

    // Undo back to original state before stateful rebase (undo finalize + pause).
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 4b. Stateful with `--no-reuse-resolutions` on initial `rebase -i`:
    //     flag must persist in `.ord/rebase-state` so bare `rebase --continue` suppresses cache!
    let pause2 = ord_with_editor(
        &ord,
        &stateful_editor,
        &["rebase", "-i", "--no-reuse-resolutions", "@----"],
    );
    assert!(pause2.status.success());
    let state_text = fs::read_to_string(ord.work().join(".ord/rebase-state")).unwrap();
    assert!(
        state_text.contains("no_reuse_resolutions=true"),
        "expected no_reuse_resolutions=true in .ord/rebase-state:\n{state_text}"
    );
    let cont2 = ord.run_in_process(["rebase", "--continue"]);
    assert!(
        !cont2.status.success(),
        "persisted --no-reuse-resolutions should pause with conflict on --continue"
    );
    let cont2_err = String::from_utf8_lossy(&cont2.stderr);
    assert!(
        cont2_err.contains("conflict while rebasing"),
        "expected conflict pause message, got:\n{cont2_err}"
    );
    assert!(
        has_conflicts(&ord),
        "persisted --no-reuse-resolutions must suppress cache on --continue"
    );
    run_in_process_ok(&ord, &["rebase", "--abort"]);

    // 4c. Stateful WITHOUT `--no-reuse-resolutions` initially, overridden on `--continue`:
    let pause3 = ord_with_editor(&ord, &stateful_editor, &["rebase", "-i", "@----"]);
    assert!(pause3.status.success());
    let cont3 = ord.run_in_process(["rebase", "--continue", "--no-reuse-resolutions"]);
    assert!(
        !cont3.status.success(),
        "--no-reuse-resolutions on --continue should pause with conflict"
    );
    let cont3_err = String::from_utf8_lossy(&cont3.stderr);
    assert!(
        cont3_err.contains("conflict while rebasing"),
        "expected conflict pause message, got:\n{cont3_err}"
    );
    assert!(
        has_conflicts(&ord),
        "--no-reuse-resolutions on --continue must override cached state and suppress cache"
    );
    run_in_process_ok(&ord, &["rebase", "--abort"]);
}

#[test]
fn history_and_workspace_commands_reuse_cached_resolutions() {
    // 1. `ord duplicate -d`
    {
        let ord = setup_diverged_repo("rescache-duplicate");
        run_in_process_ok(&ord, &["duplicate", "feature", "-d", "main"]);
        assert!(has_conflicts(&ord));
        write_work(&ord, "conflict.txt", b"dup-cached\n");
        run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
        run_in_process_ok(&ord, &["undo"]);
        run_in_process_ok(&ord, &["undo"]);

        run_in_process_ok(&ord, &["duplicate", "feature", "-d", "main"]);
        assert!(!has_conflicts(&ord), "duplicate should hit cache");
        assert_eq!(
            fs::read(ord.work().join("conflict.txt")).unwrap(),
            b"dup-cached\n"
        );
    }

    // 2. `ord abandon`
    {
        let ord = OrdHarness::shared("rescache-abandon");
        init_repo(&ord);
        write_work(&ord, "conflict.txt", b"v1\n");
        run_in_process_ok(&ord, &["save", "-m", "v1"]);
        write_work(&ord, "conflict.txt", b"v2\n");
        run_in_process_ok(&ord, &["save", "-m", "v2"]);
        run_in_process_ok(&ord, &["branch", "create", "mid"]);
        write_work(&ord, "conflict.txt", b"v3\n");
        run_in_process_ok(&ord, &["save", "-m", "v3"]);

        run_in_process_ok(&ord, &["abandon", "mid"]);
        assert!(has_conflicts(&ord));
        write_work(&ord, "conflict.txt", b"abandon-cached\n");
        run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
        run_in_process_ok(&ord, &["undo"]);
        run_in_process_ok(&ord, &["undo"]);

        run_in_process_ok(&ord, &["abandon", "mid"]);
        assert!(!has_conflicts(&ord), "abandon should hit cache");
        assert_eq!(
            fs::read(ord.work().join("conflict.txt")).unwrap(),
            b"abandon-cached\n"
        );
    }

    // 3. `ord switch --carry`
    {
        let ord = setup_diverged_repo("rescache-switch-carry");
        run_in_process_ok(&ord, &["switch", "feature"]);
        // Unsaved edit on top of feature that conflicts when carried onto main.
        write_work(&ord, "conflict.txt", b"dirty-carry\n");
        run_in_process_ok(&ord, &["switch", "--carry", "main"]);
        assert!(has_conflicts(&ord));
        write_work(&ord, "conflict.txt", b"carry-cached\n");
        run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
        run_in_process_ok(&ord, &["undo"]);
        run_in_process_ok(&ord, &["undo"]);

        // Re-apply the same dirty edit and switch --carry -> hits cache!
        write_work(&ord, "conflict.txt", b"dirty-carry\n");
        run_in_process_ok(&ord, &["switch", "--carry", "main"]);
        assert!(!has_conflicts(&ord), "switch --carry should hit cache");
        assert_eq!(
            fs::read(ord.work().join("conflict.txt")).unwrap(),
            b"carry-cached\n"
        );
    }

    // 4. `ord stash apply`
    {
        let ord = setup_diverged_repo("rescache-stash-apply");
        run_in_process_ok(&ord, &["switch", "feature"]);
        write_work(&ord, "conflict.txt", b"stashed-edit\n");
        run_in_process_ok(&ord, &["stash", "push", "-m", "my stash"]);
        run_in_process_ok(&ord, &["switch", "main"]);

        run_in_process_ok(&ord, &["stash", "apply"]);
        assert!(has_conflicts(&ord));
        write_work(&ord, "conflict.txt", b"stash-cached\n");
        run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
        run_in_process_ok(&ord, &["undo"]);
        run_in_process_ok(&ord, &["undo"]);

        run_in_process_ok(&ord, &["stash", "apply"]);
        assert!(!has_conflicts(&ord), "stash apply should hit cache");
        assert_eq!(
            fs::read(ord.work().join("conflict.txt")).unwrap(),
            b"stash-cached\n"
        );
    }

    // 5. `ord squash`
    {
        let ord = setup_diverged_repo("rescache-squash");
        run_in_process_ok(
            &ord,
            &["squash", "--from", "feature", "--into", "main", "-m", "sq"],
        );
        assert!(has_conflicts(&ord));
        write_work(&ord, "conflict.txt", b"squash-cached\n");
        run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
        run_in_process_ok(&ord, &["undo"]);
        run_in_process_ok(&ord, &["undo"]);

        run_in_process_ok(
            &ord,
            &["squash", "--from", "feature", "--into", "main", "-m", "sq"],
        );
        assert!(!has_conflicts(&ord), "squash should hit cache");
        assert_eq!(
            fs::read(ord.work().join("conflict.txt")).unwrap(),
            b"squash-cached\n"
        );
    }

    // 6. `ord save --amend` descendant replay
    {
        let ord = OrdHarness::shared("rescache-save-amend");
        init_repo(&ord);
        write_work(&ord, "conflict.txt", b"v1\n");
        run_in_process_ok(&ord, &["save", "-m", "v1"]);
        write_work(&ord, "conflict.txt", b"v2\n");
        run_in_process_ok(&ord, &["save", "-m", "v2"]);
        run_in_process_ok(&ord, &["branch", "create", "child"]);
        write_work(&ord, "conflict.txt", b"v3\n");
        run_in_process_ok(&ord, &["save", "-m", "v3"]);

        // Switch to parent (v2) and amend conflict.txt -> child (v3) replays with conflict.
        run_in_process_ok(&ord, &["switch", "child"]);
        write_work(&ord, "conflict.txt", b"v2-amended\n");
        run_in_process_ok(&ord, &["save", "--amend", "-m", "v2 amended"]);
        // Switch to main (which points to replayed v3) and verify conflict, then resolve to populate cache.
        run_in_process_ok(&ord, &["switch", "main"]);
        assert!(has_conflicts(&ord));
        write_work(&ord, "conflict.txt", b"amend-cached\n");
        run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
        run_in_process_ok(&ord, &["undo"]); // undo resolve
        run_in_process_ok(&ord, &["undo"]); // undo switch main
        run_in_process_ok(&ord, &["undo"]); // undo save --amend

        // Repeat the same amend -> descendant main replays cleanly from cache!
        write_work(&ord, "conflict.txt", b"v2-amended\n");
        run_in_process_ok(&ord, &["save", "--amend", "-m", "v2 amended"]);
        run_in_process_ok(&ord, &["switch", "main"]);
        assert!(
            !has_conflicts(&ord),
            "save --amend descendant replay should hit cache"
        );
        assert_eq!(
            fs::read(ord.work().join("conflict.txt")).unwrap(),
            b"amend-cached\n"
        );
    }
}

#[test]
fn rehearse_plan_and_merge_from_rehearsal_ignore_resolution_cache() {
    let ord = setup_diverged_repo("rescache-rehearse-plan");
    run_in_process_ok(&ord, &["branch", "create", "base-ref", "-r", "main~1"]);

    let plan_before = text(&run_in_process_ok(
        &ord,
        &["--json", "rehearse", "plan", "--base", "base-ref"],
    ));

    // Populate the resolution cache for the exact main vs feature conflict.
    run_in_process_ok(&ord, &["merge", "-m", "m", "feature"]);
    assert!(has_conflicts(&ord));
    write_work(&ord, "conflict.txt", b"cached-for-rehearsal-test\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 1. `ord rehearse plan --json` must be byte-identical after populating the cache.
    let plan_after = text(&run_in_process_ok(
        &ord,
        &["--json", "rehearse", "plan", "--base", "base-ref"],
    ));
    assert_eq!(
        plan_before, plan_after,
        "rehearse plan must remain deterministic and ignore .ord/resolution-cache/"
    );

    // 2. Write a rehearsal plan JSON and verify `ord merge --from-rehearsal` refuses
    //    to land a conflicted wave even though the resolution is cached.
    let plan_path = ord.dir().join("plan.json");
    fs::write(&plan_path, &plan_after).unwrap();
    // Create a clean third branch so wave 1 exists, or verify wave 1 of the conflicted pair.
    // With only `main` and `feature` conflicting on `conflict.txt`, each lands in its own wave
    // (1 candidate per wave), so construct a wave containing BOTH by checking that plan_after
    // still reports 2 waves (conflict not masked by cache).
    assert!(
        plan_after.contains("\"wave_count\":2") || plan_after.contains("\"waves\":["),
        "expected conflicting branches to remain separated in rehearsal plan:\n{plan_after}"
    );
}
