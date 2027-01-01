//! End-to-end integration tests for per-workspace state isolation (`.ord/head`,
//! `.ord/bisect-state.json`, `.ord/rebase-state`), workspace lifecycle commands
//! (`root`, `rename`, `remove`, `prune`), cross-workspace `ord switch` branch
//! conflict guards, and per-worktree `ord sparse` isolation.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;

#[cfg(unix)]
use crate::in_process_runner::run_ord_in_process_with_env;
use crate::in_process_runner::{
    ok_ord_in_process, ok_ord_in_process_in, run_ord_in_process, run_ord_in_process_in,
};
use pqvcs_cli_core::helpers::strip_windows_verbatim_prefix;
use pqvcs_cli_test_support::git::{colocated_repo, git_ok};
#[cfg(unix)]
use pqvcs_cli_test_support::ok_output;
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn canonical_root(path: &Path) -> PathBuf {
    let canonical = fs::canonicalize(path).unwrap();
    strip_windows_verbatim_prefix(&canonical).into_owned()
}

#[test]
fn parallel_branch_switch_and_save_isolate_per_workspace_head() {
    let ord = OrdHarness::shared("ws-head-isolation");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "base"]);

    // Create branches feat-a and feat-b, attach primary to feat-a.
    ok_ord_in_process(&ord, &["branch", "create", "feat-a"]);
    ok_ord_in_process(&ord, &["branch", "create", "feat-b"]);
    ok_ord_in_process(&ord, &["switch", "feat-a"]);

    let primary_head_before = fs::read_to_string(ord.work().join(".ord/head")).unwrap();
    assert!(
        primary_head_before.starts_with("attached feat-a\n"),
        "expected primary attached to feat-a, got: {primary_head_before}"
    );

    // Add a secondary workspace; its local .ord/head must start detached.
    let ws2 = ord.work().parent().unwrap().join("ws-feat-b");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "worker",
        ],
    );
    let secondary_head_initial = fs::read_to_string(ws2.join(".ord/head")).unwrap();
    assert_eq!(secondary_head_initial, "detached\n");

    // Saving in the newly created detached secondary workspace must not advance `main`.
    let main_before = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "main", "--no-graph", "--json"],
    ));
    fs::write(ws2.join("detached.txt"), b"detached work\n").unwrap();
    ok_ord_in_process_in(&ord, &ws2, &["save", "-m", "detached save"]);
    let main_after = stdout(&ok_ord_in_process(
        &ord,
        &["log", "-r", "main", "--no-graph", "--json"],
    ));
    assert_eq!(
        main_before, main_after,
        "detached secondary save must not advance main"
    );

    // Switch secondary workspace to feat-b; primary .ord/head must remain attached to feat-a.
    ok_ord_in_process_in(&ord, &ws2, &["switch", "feat-b"]);
    let primary_head_after = fs::read_to_string(ord.work().join(".ord/head")).unwrap();
    assert_eq!(
        primary_head_before, primary_head_after,
        "secondary switch must not modify primary .ord/head"
    );
    let secondary_head = fs::read_to_string(ws2.join(".ord/head")).unwrap();
    assert!(
        secondary_head.starts_with("attached feat-b\n"),
        "expected secondary attached to feat-b, got: {secondary_head}"
    );

    // Save in primary -> advances feat-a, not feat-b.
    fs::write(ord.work().join("a.txt"), b"from primary\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "primary on feat-a"]);

    // Save in secondary -> advances feat-b, not feat-a.
    fs::write(ws2.join("b.txt"), b"from secondary\n").unwrap();
    ok_ord_in_process_in(&ord, &ws2, &["save", "-m", "secondary on feat-b"]);

    let feat_a_log = stdout(&ok_ord_in_process(&ord, &["log", "-r", "feat-a"]));
    assert!(
        feat_a_log.contains("primary on feat-a"),
        "expected feat-a to advance with primary save:\n{feat_a_log}"
    );
    assert!(
        !feat_a_log.contains("secondary on feat-b"),
        "feat-a must not contain secondary save:\n{feat_a_log}"
    );

    let feat_b_log = stdout(&ok_ord_in_process(&ord, &["log", "-r", "feat-b"]));
    assert!(
        feat_b_log.contains("secondary on feat-b"),
        "expected feat-b to advance with secondary save:\n{feat_b_log}"
    );
    assert!(
        !feat_b_log.contains("primary on feat-a"),
        "feat-b must not contain primary save:\n{feat_b_log}"
    );
}

#[test]
fn switch_refuses_branch_checked_out_in_another_workspace_unless_forced() {
    let ord = OrdHarness::shared("ws-switch-conflict");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("f.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);
    ok_ord_in_process(&ord, &["branch", "create", "feat-a"]);
    ok_ord_in_process(&ord, &["branch", "create", "feat-b"]);
    ok_ord_in_process(&ord, &["switch", "feat-a"]);

    let ws2 = ord.work().parent().unwrap().join("ws-two");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws2.to_str().unwrap(), "--name", "ws2"],
    );

    // Secondary workspace cannot attach to feat-a while default is attached to it.
    let denied = run_ord_in_process_in(&ord, &ws2, &["switch", "feat-a"]);
    assert!(!denied.status.success(), "expected switch conflict error");
    let err = stderr(&denied);
    assert!(
        err.contains("default") && err.contains("feat-a"),
        "expected error naming conflicting workspace 'default' and branch 'feat-a', got:\n{err}"
    );

    // Dry-run also reports the conflict.
    let denied_dry = run_ord_in_process_in(&ord, &ws2, &["switch", "feat-a", "--dry-run"]);
    assert!(!denied_dry.status.success());

    // Secondary attaches to feat-b cleanly.
    ok_ord_in_process_in(&ord, &ws2, &["switch", "feat-b"]);

    // Primary cannot attach to feat-b while ws2 is attached to it.
    let denied_primary = run_ord_in_process(&ord, &["switch", "feat-b"]);
    assert!(!denied_primary.status.success());
    let err_primary = stderr(&denied_primary);
    assert!(
        err_primary.contains("ws2") && err_primary.contains("feat-b"),
        "expected error naming 'ws2' and 'feat-b', got:\n{err_primary}"
    );

    // Explicit --force overrides the cross-workspace guard.
    ok_ord_in_process(&ord, &["switch", "feat-b", "--force"]);
}

#[test]
fn concurrent_bisect_and_interactive_rebase_are_isolated_per_workspace() {
    let ord = OrdHarness::shared_executable("ws-bisect-rebase-isolation");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("v.txt"), b"1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c1"]);
    ok_ord_in_process(&ord, &["branch", "create", "b-good"]);

    fs::write(ord.work().join("v.txt"), b"2\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c2"]);

    fs::write(ord.work().join("v.txt"), b"3\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "c3"]);
    ok_ord_in_process(&ord, &["branch", "create", "b-bad"]);
    ok_ord_in_process(&ord, &["branch", "create", "other"]);

    let ws2 = ord.work().parent().unwrap().join("ws-parallel");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws2.to_str().unwrap(),
            "--name",
            "parallel",
        ],
    );

    // Start bisect in primary workspace.
    ok_ord_in_process(
        &ord,
        &["bisect", "start", "--good", "b-good", "--bad", "b-bad"],
    );
    assert!(ord.work().join(".ord/bisect-state.json").is_file());
    assert!(!ws2.join(".ord/bisect-state.json").exists());

    // Primary save is blocked by bisect, but secondary switch, save, and bisect all succeed.
    let blocked_primary = run_ord_in_process(&ord, &["save", "-m", "blocked"]);
    assert!(!blocked_primary.status.success());

    ok_ord_in_process_in(&ord, &ws2, &["switch", "other"]);
    fs::write(ws2.join("fix.txt"), b"fix\n").unwrap();
    ok_ord_in_process_in(
        &ord,
        &ws2,
        &["save", "-m", "secondary save during primary bisect"],
    );

    // Secondary can also run its own independent bisect session.
    ok_ord_in_process_in(
        &ord,
        &ws2,
        &["bisect", "start", "--good", "b-good", "--bad", "b-bad"],
    );
    assert!(ws2.join(".ord/bisect-state.json").is_file());
    ok_ord_in_process_in(&ord, &ws2, &["bisect", "reset"]);
    assert!(!ws2.join(".ord/bisect-state.json").exists());
    // Primary bisect is still active and unaffected.
    assert!(ord.work().join(".ord/bisect-state.json").is_file());
    ok_ord_in_process(&ord, &["bisect", "reset"]);
    assert!(!ord.work().join(".ord/bisect-state.json").exists());

    // Interactive rebase isolation (Unix shell editor script that rewrites first `pick` to `edit`).
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;

        let editor = ord.dir().join("edit-todo.sh");
        fs::write(
            &editor,
            "#!/bin/sh\nsed '1s/^pick /edit /' \"$1\" > \"$1.tmp\" && mv \"$1.tmp\" \"$1\"\n",
        )
        .unwrap();
        let mut perms = fs::metadata(&editor).unwrap().permissions();
        perms.set_mode(0o755);
        fs::set_permissions(&editor, perms).unwrap();

        ok_output(run_ord_in_process_with_env(
            &ord,
            &ord.work(),
            ["rebase", "-i", "-d", "b-good"],
            &[
                ("EDITOR", Some(editor.as_os_str())),
                ("VISUAL", Some(editor.as_os_str())),
            ],
        ));
        assert!(ord.work().join(".ord/rebase-state").is_file());
        assert!(!ws2.join(".ord/rebase-state").exists());

        // Secondary workspace can save and run its own interactive rebase concurrently.
        fs::write(ws2.join("during-rebase.txt"), b"ok\n").unwrap();
        ok_ord_in_process_in(
            &ord,
            &ws2,
            &["save", "-m", "secondary save during primary rebase"],
        );

        ok_output(run_ord_in_process_with_env(
            &ord,
            &ws2,
            ["rebase", "-i", "-d", "b-good"],
            &[
                ("EDITOR", Some(editor.as_os_str())),
                ("VISUAL", Some(editor.as_os_str())),
            ],
        ));
        assert!(ws2.join(".ord/rebase-state").is_file());

        // Abort both independently.
        ok_ord_in_process_in(&ord, &ws2, &["rebase", "--abort"]);
        assert!(!ws2.join(".ord/rebase-state").exists());
        assert!(ord.work().join(".ord/rebase-state").is_file());
        ok_ord_in_process(&ord, &["rebase", "--abort"]);
        assert!(!ord.work().join(".ord/rebase-state").exists());
    }
}

#[test]
fn workspace_root_rename_remove_and_prune_native_and_json() {
    let ord = OrdHarness::shared("ws-lifecycle-native");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let ws_a = ord.work().parent().unwrap().join("ws-a");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_a.to_str().unwrap(),
            "--name",
            "alpha",
        ],
    );

    // Registry records `.ord/workspaces/alpha/root`.
    let reg_file = ord.work().join(".ord/workspaces/alpha/root");
    assert!(
        reg_file.is_file(),
        "expected registry file at {}",
        reg_file.display()
    );

    // `ord workspace root` (current and named, human and --json).
    let root_default = stdout(&ok_ord_in_process(&ord, &["workspace", "root"]));
    assert_eq!(Path::new(root_default.trim()), canonical_root(&ord.work()));

    let root_alpha = stdout(&ok_ord_in_process(&ord, &["workspace", "root", "alpha"]));
    assert_eq!(Path::new(root_alpha.trim()), canonical_root(&ws_a));

    let root_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "root", "alpha", "--json"],
    ));
    assert!(
        root_json.contains("\"command\":\"workspace root\"")
            && root_json.contains("\"name\":\"alpha\""),
        "{root_json}"
    );

    // `ord workspace rename alpha beta --json`.
    let rename_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "rename", "alpha", "beta", "--json"],
    ));
    assert!(
        rename_json.contains("\"command\":\"workspace rename\"")
            && rename_json.contains("\"old_name\":\"alpha\"")
            && rename_json.contains("\"new_name\":\"beta\""),
        "{rename_json}"
    );
    assert!(!ord.work().join(".ord/workspaces/alpha").exists());
    assert!(ord.work().join(".ord/workspaces/beta/root").is_file());
    let pointer = fs::read_to_string(ws_a.join(".ord/workspace")).unwrap();
    assert!(pointer.contains("name = beta\n"), "{pointer}");

    // `ord workspace remove` refuses dirty working copy without --force.
    fs::write(ws_a.join("file.txt"), b"unsaved edit\n").unwrap();
    let dirty_remove = run_ord_in_process(&ord, &["workspace", "remove", "beta"]);
    assert!(!dirty_remove.status.success());
    assert!(
        stderr(&dirty_remove).contains("unsaved changes"),
        "{}",
        stderr(&dirty_remove)
    );

    // Refuses active bisect session without --force.
    fs::write(ws_a.join("file.txt"), b"v1\n").unwrap();
    fs::write(ws_a.join(".ord/bisect-state.json"), b"{}\n").unwrap();
    let bisect_remove = run_ord_in_process(&ord, &["workspace", "remove", "beta"]);
    assert!(!bisect_remove.status.success());
    assert!(
        stderr(&bisect_remove).contains("bisect"),
        "{}",
        stderr(&bisect_remove)
    );
    fs::remove_file(ws_a.join(".ord/bisect-state.json")).unwrap();

    // Refuses active rebase session without --force.
    fs::write(
        ws_a.join(".ord/rebase-state"),
        b"schema=pqvcs/rebase-state/v1\n",
    )
    .unwrap();
    let rebase_remove = run_ord_in_process(&ord, &["workspace", "remove", "beta"]);
    assert!(!rebase_remove.status.success());
    assert!(
        stderr(&rebase_remove).contains("rebase"),
        "{}",
        stderr(&rebase_remove)
    );

    // `--force` removes workspace cleanly even with rebase-state present.
    let remove_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "remove", "beta", "--force", "--json"],
    ));
    assert!(
        remove_json.contains("\"command\":\"workspace remove\"")
            && remove_json.contains("\"name\":\"beta\"")
            && remove_json.contains("\"removed_directory\":true"),
        "{remove_json}"
    );
    assert!(!ws_a.exists());
    assert!(!ord.work().join(".ord/workspaces/beta").exists());

    // Add another workspace, delete its directory manually, and test `prune --dry-run` + `prune`.
    let ws_gone = ord.work().parent().unwrap().join("ws-gone");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_gone.to_str().unwrap(),
            "--name",
            "gone",
        ],
    );
    fs::remove_dir_all(&ws_gone).unwrap();

    let dry_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "prune", "--dry-run", "--json"],
    ));
    assert!(
        dry_json.contains("\"dry_run\":true") && dry_json.contains("\"name\":\"gone\""),
        "{dry_json}"
    );
    // Still present after dry-run.
    assert!(ord.work().join(".ord/workspaces/gone/root").is_file());

    let prune_json = stdout(&ok_ord_in_process(&ord, &["workspace", "prune", "--json"]));
    assert!(
        prune_json.contains("\"dry_run\":false") && prune_json.contains("\"name\":\"gone\""),
        "{prune_json}"
    );
    assert!(!ord.work().join(".ord/workspaces/gone").exists());
    let list_after = stdout(&ok_ord_in_process(&ord, &["workspace", "list"]));
    assert!(!list_after.contains("gone"), "{list_after}");

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn workspace_lifecycle_and_sparse_isolation_in_colocated_repo() {
    let ord = colocated_repo("ws-colocated-lifecycle-sparse");
    fs::create_dir_all(ord.work().join("dir-a")).unwrap();
    fs::create_dir_all(ord.work().join("dir-b")).unwrap();
    fs::write(ord.work().join("dir-a/a.txt"), b"a\n").unwrap();
    fs::write(ord.work().join("dir-b/b.txt"), b"b\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "initial files"]);

    let ws_wt = ord.work().parent().unwrap().join("ws-wt");
    ok_ord_in_process(
        &ord,
        &["workspace", "add", ws_wt.to_str().unwrap(), "--name", "wt1"],
    );
    assert!(ws_wt.join(".git").is_file());
    assert!(ws_wt.join("dir-a/a.txt").is_file());
    assert!(ws_wt.join("dir-b/b.txt").is_file());

    // `ord sparse set dir-a` in secondary worktree must NOT affect primary worktree.
    ok_ord_in_process_in(&ord, &ws_wt, &["sparse", "set", "dir-a"]);
    assert!(ws_wt.join("dir-a/a.txt").is_file());
    assert!(!ws_wt.join("dir-b/b.txt").exists());
    assert!(
        ord.work().join("dir-a/a.txt").is_file() && ord.work().join("dir-b/b.txt").is_file(),
        "primary worktree files must remain untouched"
    );

    let primary_sparse = Command::new("git")
        .args(["config", "--get", "core.sparseCheckout"])
        .current_dir(ord.work())
        .output()
        .unwrap();
    assert!(
        stdout(&primary_sparse).trim().is_empty(),
        "primary core.sparseCheckout must remain unset, got: {}",
        stdout(&primary_sparse)
    );
    let wt_sparse = Command::new("git")
        .args(["config", "--get", "core.sparseCheckout"])
        .current_dir(&ws_wt)
        .output()
        .unwrap();
    assert!(wt_sparse.status.success());
    assert_eq!(stdout(&wt_sparse).trim(), "true");

    // Rename, root, and remove in colocated repo.
    ok_ord_in_process(&ord, &["workspace", "rename", "wt1", "wt2"]);
    let root_wt2 = stdout(&ok_ord_in_process(&ord, &["workspace", "root", "wt2"]));
    assert_eq!(Path::new(root_wt2.trim()), canonical_root(&ws_wt));

    let remove_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "remove", "wt2", "--json"],
    ));
    assert!(
        remove_json.contains("\"git_worktree_removed\":true")
            && remove_json.contains("\"removed_directory\":true"),
        "{remove_json}"
    );
    assert!(!ws_wt.exists());

    // Prune a manually deleted colocated worktree.
    let ws_stale = ord.work().parent().unwrap().join("ws-stale-wt");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_stale.to_str().unwrap(),
            "--name",
            "stale-wt",
        ],
    );
    fs::remove_dir_all(&ws_stale).unwrap();
    ok_ord_in_process(&ord, &["workspace", "prune"]);
    let wt_list = String::from_utf8_lossy(&git_ok(&ord, &["worktree", "list"])).into_owned();
    assert!(
        !wt_list.contains("ws-stale-wt"),
        "expected git worktree prune to clear deleted worktree:\n{wt_list}"
    );

    ok_ord_in_process(&ord, &["verify"]);
}

#[test]
fn workspace_resolve_found_stale_missing_and_unknown_json() {
    let ord = OrdHarness::shared("ws-resolve-json");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let ws_a = ord.work().parent().unwrap().join("ws-resolve-a");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_a.to_str().unwrap(),
            "--name",
            "alpha",
        ],
    );

    // 1. Default workspace resolves cleanly.
    let def_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "resolve", "default", "--json"],
    ));
    assert!(
        def_json.contains("\"command\":\"workspace resolve\"")
            && def_json.contains("\"name\":\"default\"")
            && def_json.contains("\"found\":true")
            && def_json.contains("\"available\":true")
            && def_json.contains("\"stale\":false"),
        "{def_json}"
    );

    // 2. Secondary workspace resolves cleanly.
    let alpha_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "resolve", "alpha", "--json"],
    ));
    assert!(
        alpha_json.contains("\"name\":\"alpha\"")
            && alpha_json.contains("\"found\":true")
            && alpha_json.contains("\"available\":true")
            && alpha_json.contains("\"stale\":false")
            && alpha_json.contains("\"unavailable_reason\":null")
            && alpha_json.contains("\"registered_workspaces\":[]"),
        "{alpha_json}"
    );

    // 3. Unknown workspace returns found:false with sorted registered_workspaces.
    let unknown_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "resolve", "does-not-exist", "--json"],
    ));
    assert!(
        unknown_json.contains("\"name\":\"does-not-exist\"")
            && unknown_json.contains("\"found\":false")
            && unknown_json.contains("\"path\":null")
            && unknown_json.contains("\"available\":false")
            && unknown_json.contains("\"registered_workspaces\":[\"default\",\"alpha\"]"),
        "{unknown_json}"
    );

    // 4. Stale secondary workspace reports stale:true and available:false in O(1).
    ok_ord_in_process(
        &ord,
        &["describe", "-r", "alpha@", "-m", "rewritten from primary"],
    );
    let stale_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "resolve", "alpha", "--json"],
    ));
    assert!(
        stale_json.contains("\"name\":\"alpha\"")
            && stale_json.contains("\"found\":true")
            && stale_json.contains("\"available\":false")
            && stale_json.contains("\"stale\":true")
            && stale_json.contains("update-stale"),
        "{stale_json}"
    );

    // 5. Missing workspace directory reports found:true, available:false, stale:false.
    fs::remove_dir_all(&ws_a).unwrap();
    let missing_json = stdout(&ok_ord_in_process(
        &ord,
        &["workspace", "resolve", "alpha", "--json"],
    ));
    assert!(
        missing_json.contains("\"name\":\"alpha\"")
            && missing_json.contains("\"found\":true")
            && missing_json.contains("\"available\":false")
            && missing_json.contains("\"stale\":false")
            && missing_json.contains("does not exist"),
        "{missing_json}"
    );
}

#[test]
fn workspace_resolve_text_mode_returns_cli_errors_and_keeps_stdout_clean() {
    let ord = OrdHarness::shared("ws-resolve-text");
    ok_ord_in_process(&ord, &["init", "--no-git"]);

    fs::write(ord.work().join("file.txt"), b"v1\n").unwrap();
    ok_ord_in_process(&ord, &["save", "-m", "v1"]);

    let ws_a = ord.work().parent().unwrap().join("ws-resolve-text-a");
    ok_ord_in_process(
        &ord,
        &[
            "workspace",
            "add",
            ws_a.to_str().unwrap(),
            "--name",
            "alpha",
        ],
    );

    // 1. Available workspaces print only the bare path to stdout and exit 0.
    let def_out = ok_ord_in_process(&ord, &["workspace", "resolve", "default"]);
    assert!(
        stderr(&def_out).is_empty(),
        "unexpected stderr: {}",
        stderr(&def_out)
    );
    let def_stdout = stdout(&def_out);
    assert!(def_stdout.ends_with('\n'), "{def_stdout:?}");
    assert_eq!(
        canonical_root(Path::new(def_stdout.trim_end_matches(['\r', '\n']))),
        canonical_root(&ord.work())
    );

    let alpha_out = ok_ord_in_process(&ord, &["workspace", "resolve", "alpha"]);
    assert!(
        stderr(&alpha_out).is_empty(),
        "unexpected stderr: {}",
        stderr(&alpha_out)
    );
    let alpha_stdout = stdout(&alpha_out);
    assert!(alpha_stdout.ends_with('\n'), "{alpha_stdout:?}");
    assert_eq!(
        canonical_root(Path::new(alpha_stdout.trim_end_matches(['\r', '\n']))),
        canonical_root(&ws_a)
    );

    // 2. Missing workspace exits non-zero with empty stdout and stderr diagnostic.
    let missing_out = run_ord_in_process(&ord, &["workspace", "resolve", "does-not-exist"]);
    assert_eq!(missing_out.status.code(), Some(1));
    assert!(
        stdout(&missing_out).is_empty(),
        "expected empty stdout, got: {}",
        stdout(&missing_out)
    );
    let missing_err = stderr(&missing_out);
    assert!(
        missing_err.contains("workspace 'does-not-exist' does not exist")
            && missing_err.contains("ord workspace list"),
        "{missing_err}"
    );

    // 3. Stale secondary workspace exits non-zero with StaleWorkspace diagnostic on stderr.
    ok_ord_in_process(
        &ord,
        &["describe", "-r", "alpha@", "-m", "rewritten from primary"],
    );
    let stale_out = run_ord_in_process(&ord, &["workspace", "resolve", "alpha"]);
    assert_eq!(stale_out.status.code(), Some(1));
    assert!(
        stdout(&stale_out).is_empty(),
        "expected empty stdout, got: {}",
        stdout(&stale_out)
    );
    let stale_err = stderr(&stale_out);
    assert!(
        stale_err.contains("workspace 'alpha' working copy is stale")
            && stale_err.contains("ord workspace update-stale"),
        "{stale_err}"
    );

    // 4. Missing workspace directory exits non-zero with empty stdout and reason on stderr.
    fs::remove_dir_all(&ws_a).unwrap();
    let missing_dir_out = run_ord_in_process(&ord, &["workspace", "resolve", "alpha"]);
    assert_eq!(missing_dir_out.status.code(), Some(1));
    assert!(
        stdout(&missing_dir_out).is_empty(),
        "expected empty stdout, got: {}",
        stdout(&missing_dir_out)
    );
    let missing_dir_err = stderr(&missing_dir_out);
    assert!(
        missing_dir_err.contains("workspace 'alpha' is unavailable:")
            && missing_dir_err.contains("does not exist"),
        "{missing_dir_err}"
    );

    // 5. Unregistered workspace root exits non-zero with empty stdout and reason on stderr.
    pqvcs_cli_core::workspace_registry::remove_workspace_root(&ord.work().join(".ord"), "alpha")
        .unwrap();
    let unreg_out = run_ord_in_process(&ord, &["workspace", "resolve", "alpha"]);
    assert_eq!(unreg_out.status.code(), Some(1));
    assert!(
        stdout(&unreg_out).is_empty(),
        "expected empty stdout, got: {}",
        stdout(&unreg_out)
    );
    let unreg_err = stderr(&unreg_out);
    assert!(
        unreg_err.contains("workspace 'alpha' is unavailable:")
            && unreg_err.contains("not registered"),
        "{unreg_err}"
    );

    // 6. JSON mode still exits 0 with structured envelope on stdout and empty stderr.
    let unreg_json_out = ok_ord_in_process(&ord, &["workspace", "resolve", "alpha", "--json"]);
    assert!(
        stderr(&unreg_json_out).is_empty(),
        "unexpected stderr: {}",
        stderr(&unreg_json_out)
    );
    let unreg_json = stdout(&unreg_json_out);
    assert!(
        unreg_json.contains("\"command\":\"workspace resolve\"")
            && unreg_json.contains("\"found\":true")
            && unreg_json.contains("\"available\":false")
            && unreg_json.contains("not registered"),
        "{unreg_json}"
    );
}

mod active_rename;
