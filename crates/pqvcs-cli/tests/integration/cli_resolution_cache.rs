//! End-to-end integration tests for automatic conflict resolution replay
//! (`.ord/resolution-cache/`), `ord resolve --cache-list/--cache-clear`,
//! `merge.reuse_resolutions`, `--no-reuse-resolutions`, graceful degradation,
//! and rehearsal invariance.

use crate::in_process_runner::OrdHarnessInProcessExt;
use crate::m9_schema::assert_valid_against_schema;
use pqvcs_cli_test_support::{init_repo, text, write_work, OrdHarness};
use std::fs;
use std::path::Path;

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

/// Sets up a diverged two-branch repository where `feature` and `main` both
/// modify `conflict.txt` from a shared `base` commit, leaving `feature` active.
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

    run_in_process_ok(&ord, &["switch", "feature"]);
    ord
}

fn cache_dir(ord: &OrdHarness) -> std::path::PathBuf {
    ord.work().join(".ord").join("resolution-cache")
}

fn cache_files(ord: &OrdHarness) -> Vec<std::path::PathBuf> {
    let dir = cache_dir(ord);
    if !dir.is_dir() {
        return Vec::new();
    }
    let mut files: Vec<_> = fs::read_dir(&dir)
        .unwrap()
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("cache"))
        .collect();
    files.sort();
    files
}

fn has_conflicts(ord: &OrdHarness) -> bool {
    let out = text(&run_in_process_ok(ord, &["resolve", "--list"]));
    out.contains("conflict.txt")
}

#[test]
fn resolve_take_replays_on_rebase_and_respects_no_reuse_and_config() {
    let ord = setup_diverged_repo("rescache-take");

    // 1. Initial rebase produces a conflict on conflict.txt.
    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    assert!(has_conflicts(&ord), "initial rebase should conflict");

    // 2. Resolve with --take ours -> records entry in resolution cache.
    run_in_process_ok(&ord, &["resolve", "--take", "ours", "conflict.txt"]);
    assert!(!has_conflicts(&ord), "conflict should be resolved");
    let resolved_bytes = fs::read(ord.work().join("conflict.txt")).unwrap();
    assert_eq!(cache_files(&ord).len(), 1, "expected 1 cached resolution");

    // 3. Undo the resolve and the rebase so we are back at the pre-rebase state.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // 4. Rebase again: should auto-resolve conflict.txt with zero conflicts
    //    and report auto-resolved path in text output.
    let rebased = text(&run_in_process_ok(&ord, &["rebase", "-d", "main"]));
    assert!(
        rebased.contains("auto-resolved conflict.txt from cache"),
        "expected auto-resolved summary in rebase output, got:\n{rebased}"
    );
    assert!(
        !has_conflicts(&ord),
        "rebased revision should have zero conflicts"
    );
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        resolved_bytes
    );

    // 5. Undo and rebase with --json to verify JSON auto_resolved array.
    run_in_process_ok(&ord, &["undo"]);
    let rebased_json = text(&run_in_process_ok(
        &ord,
        &["--json", "rebase", "-d", "main"],
    ));
    assert!(
        rebased_json.contains("\"auto_resolved\":[\"conflict.txt\"]"),
        "expected auto_resolved array in JSON output, got:\n{rebased_json}"
    );
    assert!(!has_conflicts(&ord));

    // 6. Undo and rebase with --no-reuse-resolutions -> emits original conflict.
    run_in_process_ok(&ord, &["undo"]);
    let no_reuse = text(&run_in_process_ok(
        &ord,
        &["rebase", "-d", "main", "--no-reuse-resolutions"],
    ));
    assert!(
        !no_reuse.contains("auto-resolved"),
        "should not auto-resolve with --no-reuse-resolutions:\n{no_reuse}"
    );
    assert!(
        has_conflicts(&ord),
        "--no-reuse-resolutions should leave conflict unresolved"
    );

    // 7. Undo, set merge.reuse_resolutions = false, rebase -> emits original conflict.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["config", "set", "merge.reuse_resolutions", "false"]);
    let disabled = text(&run_in_process_ok(&ord, &["rebase", "-d", "main"]));
    assert!(
        !disabled.contains("auto-resolved"),
        "should not auto-resolve when merge.reuse_resolutions=false:\n{disabled}"
    );
    assert!(
        has_conflicts(&ord),
        "merge.reuse_resolutions=false should leave conflict unresolved"
    );
}

#[test]
fn resolve_mark_resolved_replays_custom_content_and_cache_list_clear_work() {
    let ord = setup_diverged_repo("rescache-mark");

    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    assert!(has_conflicts(&ord));

    // Hand-edit and mark resolved.
    write_work(&ord, "conflict.txt", b"combined-manual-resolution\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);
    assert!(!has_conflicts(&ord));

    // Verify --cache-list text & JSON output.
    let list_text = text(&run_in_process_ok(&ord, &["resolve", "--cache-list"]));
    assert!(
        list_text.contains("conflict.txt"),
        "cache-list should mention conflict.txt:\n{list_text}"
    );
    let list_json = text(&run_in_process_ok(
        &ord,
        &["--json", "resolve", "--cache-list"],
    ));
    assert!(
        list_json.contains("\"count\":1") && list_json.contains("\"path\":\"conflict.txt\""),
        "cache-list JSON should show 1 entry for conflict.txt:\n{list_json}"
    );
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &list_json);

    // Undo resolve + rebase, then rebase again -> replays custom content.
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);
    let out = text(&run_in_process_ok(&ord, &["rebase", "-d", "main"]));
    assert!(
        out.contains("auto-resolved conflict.txt from cache"),
        "{out}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"combined-manual-resolution\n"
    );

    // Clear cache (JSON) and verify subsequent rebase conflicts again.
    let clear_json = text(&run_in_process_ok(
        &ord,
        &["--json", "resolve", "--cache-clear"],
    ));
    assert!(
        clear_json.contains("\"removed\":1"),
        "cache-clear JSON should report removed:1:\n{clear_json}"
    );
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &clear_json);
    let empty_list = text(&run_in_process_ok(&ord, &["resolve", "--cache-list"]));
    assert!(empty_list.contains("no cached resolutions"), "{empty_list}");
    let empty_list_json = text(&run_in_process_ok(
        &ord,
        &["--json", "resolve", "--cache-list"],
    ));
    assert!(
        empty_list_json.contains("\"count\":0") && empty_list_json.contains("\"entries\":[]"),
        "empty cache-list JSON should show 0 entries:\n{empty_list_json}"
    );
    assert_valid_against_schema("docs/m9/schemas/resolve-v1.schema.json", &empty_list_json);

    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    assert!(
        has_conflicts(&ord),
        "rebase after --cache-clear should produce conflict again"
    );
}

#[cfg(unix)]
#[test]
fn resolve_tool_replays_tool_output_on_rebase() {
    use std::os::unix::fs::PermissionsExt;

    let ord = setup_diverged_repo("rescache-tool");
    let script = ord.dir().join("merge-tool.sh");
    fs::write(
        &script,
        "#!/bin/sh\nprintf 'tool-merged-content\\n' > \"$4\"\nexit 0\n",
    )
    .unwrap();
    let mut perms = fs::metadata(&script).unwrap().permissions();
    perms.set_mode(0o755);
    fs::set_permissions(&script, perms).unwrap();

    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    assert!(has_conflicts(&ord));

    let cmd_template = format!("{} $BASE $LOCAL $REMOTE $MERGED", script.display());
    let tool_out = ord.run_in_process_with_env(
        &ord.work(),
        ["resolve", "--tool", "custom", "conflict.txt"],
        &[(
            "ORD_MERGETOOL",
            Some(std::ffi::OsStr::new(cmd_template.as_str())),
        )],
    );
    assert!(
        tool_out.status.success(),
        "resolve --tool failed: {}",
        String::from_utf8_lossy(&tool_out.stderr)
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"tool-merged-content\n"
    );

    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);
    let out = text(&run_in_process_ok(&ord, &["rebase", "-d", "main"]));
    assert!(
        out.contains("auto-resolved conflict.txt from cache"),
        "{out}"
    );
    assert!(!has_conflicts(&ord));
    assert_eq!(
        fs::read(ord.work().join("conflict.txt")).unwrap(),
        b"tool-merged-content\n"
    );
}

#[test]
fn corrupt_cache_entry_and_missing_target_object_degrade_gracefully() {
    let ord = setup_diverged_repo("rescache-degrade");

    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    write_work(&ord, "conflict.txt", b"unique-blob-for-deletion-test\n");
    run_in_process_ok(&ord, &["resolve", "--mark-resolved", "conflict.txt"]);

    let files = cache_files(&ord);
    assert_eq!(files.len(), 1);
    let cache_file = &files[0];

    // 1. Corrupt the cache file -> rebase degrades to normal conflict without error.
    let saved_cache_bytes = fs::read(cache_file).unwrap();
    fs::write(cache_file, b"corrupt\xff\xfe=not-valid").unwrap();

    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    assert!(
        has_conflicts(&ord),
        "corrupt cache file should degrade to normal conflict"
    );

    // 2. Restore valid cache file, then delete the target object from .ord/objects/
    //    so ObjectStore::contains returns false -> rebase degrades to normal conflict.
    fs::write(cache_file, &saved_cache_bytes).unwrap();
    let cache_text = String::from_utf8(saved_cache_bytes).unwrap();
    let target_line = cache_text
        .lines()
        .find_map(|l| l.strip_prefix("target = "))
        .expect("cache file must have target line");
    let target_hex = target_line
        .split(':')
        .nth(1)
        .expect("target must be alg:hex");
    let objects_dir = ord.work().join(".ord").join("objects");
    let removed = remove_loose_object_by_hex(&objects_dir, target_hex);
    assert!(
        removed,
        "expected to remove loose target object {target_hex}"
    );

    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    assert!(
        has_conflicts(&ord),
        "missing cached target object should degrade to normal conflict"
    );
}

fn remove_loose_object_by_hex(dir: &Path, hex_digest: &str) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    let mut removed = false;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            if remove_loose_object_by_hex(&p, hex_digest) {
                removed = true;
            }
        } else if let Some(name) = p.file_name().and_then(|s| s.to_str()) {
            let full = p.to_string_lossy();
            let suffix = hex_digest.get(2..).unwrap_or(hex_digest);
            if name == hex_digest || name == suffix || full.ends_with(suffix) {
                let _ = fs::remove_file(&p);
                removed = true;
            }
        }
    }
    removed
}

#[test]
fn rehearse_pairs_ignores_resolution_cache() {
    let ord = setup_diverged_repo("rescache-rehearse");

    run_in_process_ok(&ord, &["branch", "create", "base-ref", "-r", "@-"]);
    let before = text(&run_in_process_ok(
        &ord,
        &["--json", "rehearse", "pairs", "--base", "base-ref"],
    ));

    // Populate the resolution cache by rebasing & resolving.
    run_in_process_ok(&ord, &["rebase", "-d", "main"]);
    run_in_process_ok(&ord, &["resolve", "--take", "ours", "conflict.txt"]);
    assert_eq!(cache_files(&ord).len(), 1);
    run_in_process_ok(&ord, &["undo"]);
    run_in_process_ok(&ord, &["undo"]);

    // Run `ord rehearse pairs` again with populated cache: output must be identical.
    let after = text(&run_in_process_ok(
        &ord,
        &["--json", "rehearse", "pairs", "--base", "base-ref"],
    ));
    assert_eq!(
        before, after,
        "rehearse pairs must produce identical conflict matrix regardless of resolution cache"
    );
}
