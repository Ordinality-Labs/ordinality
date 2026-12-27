//! Integration tests for managed isolated/ephemeral/named `ord agent`
//! workspaces and `ord workspace forget --delete [--force]`.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use pqvcs_cli_test_support::git::{colocated_repo, git_ok, ok, ord_command};
use pqvcs_cli_test_support::{stderr, stdout, OrdHarness};

fn ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.current_dir(dir);
    cmd
}

fn ord_with_ws_dir(ord: &OrdHarness, ws_base: &Path, args: &[&str]) -> Command {
    let mut cmd = ord_command(ord, args);
    cmd.env("ORD_WORKSPACES_DIR", ws_base);
    cmd
}

fn run_ord_in(ord: &OrdHarness, dir: &Path, args: &[&str]) -> Output {
    ord_in(ord, dir, args).output().unwrap()
}

fn parse_first_run_id_and_workspace(list_json: &str) -> (String, String) {
    let run_marker = "\"run_id\":\"";
    let run_start = list_json.find(run_marker).expect("run_id in json") + run_marker.len();
    let run_end = list_json[run_start..].find('"').unwrap() + run_start;
    let run_id = list_json[run_start..run_end].to_owned();

    let ws_marker = "\"workspace\":\"";
    let ws_start = list_json.find(ws_marker).expect("workspace in json") + ws_marker.len();
    let ws_end = list_json[ws_start..].find('"').unwrap() + ws_start;
    let workspace = list_json[ws_start..ws_end].to_owned();
    (run_id, workspace)
}

fn extract_kept_path(err_text: &str) -> PathBuf {
    for line in err_text.lines() {
        if let Some(idx) = line.find(" kept at ") {
            return PathBuf::from(line[idx + " kept at ".len()..].trim());
        }
        if let Some(idx) = line.find(" at ")
            && line.contains("keeping ephemeral workspace")
        {
            let rest = &line[idx + " at ".len()..];
            if let Some(end) = rest.find(" because ") {
                return PathBuf::from(rest[..end].trim());
            }
        }
    }
    panic!("could not find workspace path in stderr:\n{err_text}");
}

#[test]
fn agent_rejects_conflicting_workspace_flags_on_cli() {
    let ord = OrdHarness::new("agent-ws-flags");
    ok(ord_command(&ord, &["init", "--no-git"]));

    for bad_args in [
        &["agent", "--isolated", "--workspace", "worker", "--", "true"][..],
        &["agent", "--isolated", "--ephemeral", "--", "true"][..],
        &[
            "agent",
            "--ephemeral",
            "--workspace",
            "worker",
            "--",
            "true",
        ][..],
        &["agent", "--base", "@-", "--", "true"][..],
    ] {
        let out = ord_command(&ord, bad_args).output().unwrap();
        assert!(
            !out.status.success(),
            "expected failure for {bad_args:?}, got success: {}",
            stdout(&out)
        );
    }
}

#[cfg(unix)]
#[test]
fn agent_isolated_creates_external_workspace_inspects_and_undoes_preserving_workspaces() {
    let ord = OrdHarness::new("agent-isolated");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    // Add an unrelated secondary workspace to confirm `undo --run` preserves all
    // entries in `View.workspaces()`.
    let side_dir = ord.work().parent().unwrap().join("side-ws");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            side_dir.to_str().unwrap(),
            "--name",
            "side",
        ],
    ));

    let ws_base = ord.work().parent().unwrap().join("managed-workspaces");
    let run_out = ok(ord_with_ws_dir(
        &ord,
        &ws_base,
        &[
            "agent",
            "--isolated",
            "-m",
            "isolated feature",
            "--",
            "sh",
            "-c",
            "printf 'isolated\\n' > feature.txt",
        ],
    ));
    let err_text = stderr(&run_out);
    let kept_path = extract_kept_path(&err_text);
    assert!(
        kept_path.starts_with(&ws_base),
        "expected workspace under {}, got {}",
        ws_base.display(),
        kept_path.display()
    );
    assert!(
        !kept_path.starts_with(ord.work()),
        "isolated workspace must be outside primary working tree"
    );
    assert!(kept_path.join("feature.txt").exists());
    assert!(!ord.work().join("feature.txt").exists());

    // `ord agent list` shows WORKSPACE column and JSON includes workspace name.
    let list_text = stdout(&ok(ord_command(&ord, &["agent", "list"])));
    assert!(list_text.contains("WORKSPACE"), "{list_text}");
    let list_json = stdout(&ok(ord_command(&ord, &["agent", "list", "--json"])));
    let (run_id, ws_name) = parse_first_run_id_and_workspace(&list_json);
    assert!(
        ws_name.starts_with("agent-"),
        "unexpected ws name: {ws_name}"
    );
    assert!(list_text.contains(&ws_name), "{list_text}");

    // `ord agent show` (text & JSON) and `ord agent diff` resolve the secondary workspace.
    let prefix = &run_id[..8];
    let show_text = stdout(&ok(ord_command(&ord, &["agent", "show", prefix])));
    assert!(show_text.contains(&ws_name), "{show_text}");
    assert!(show_text.contains("feature.txt"), "{show_text}");

    let show_json = stdout(&ok(ord_command(&ord, &["agent", "show", prefix, "--json"])));
    assert!(
        show_json.contains(&format!("\"workspace\":\"{ws_name}\"")),
        "{show_json}"
    );
    assert!(show_json.contains("feature.txt"), "{show_json}");

    let diff_text = stdout(&ok(ord_command(&ord, &["agent", "diff", prefix])));
    assert!(diff_text.contains("feature.txt"), "{diff_text}");
    assert!(diff_text.contains("+isolated"), "{diff_text}");

    // `ord undo --run` in the isolated workspace reverts `feature.txt` and keeps
    // `default`, `side`, and `ws_name` intact in `View`.
    ok(ord_in(
        &ord,
        &kept_path,
        &["undo", "--run", prefix, "--yes"],
    ));
    assert!(
        !kept_path.join("feature.txt").exists(),
        "feature.txt should be reverted by undo --run"
    );
    let ws_list = stdout(&ok(ord_command(&ord, &["workspace", "list"])));
    assert!(ws_list.contains("default:"), "{ws_list}");
    assert!(ws_list.contains("side:"), "{ws_list}");
    assert!(ws_list.contains(&format!("{ws_name}:")), "{ws_list}");

    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn agent_workspace_flag_and_base_flag_target_expected_workspace_and_revision() {
    let ord = OrdHarness::new("agent-ws-and-base");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v1"]));

    fs::write(ord.work().join("base.txt"), b"v2\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "v2"]));

    // Named workspace registered by `ord workspace add`.
    let worker_dir = ord.work().parent().unwrap().join("worker-ws");
    ok(ord_command(
        &ord,
        &[
            "workspace",
            "add",
            worker_dir.to_str().unwrap(),
            "--name",
            "worker",
        ],
    ));

    ok(ord_command(
        &ord,
        &[
            "agent",
            "--workspace",
            "worker",
            "-m",
            "worker edit",
            "--",
            "sh",
            "-c",
            "printf 'from-worker\\n' > worker.txt",
        ],
    ));
    assert!(worker_dir.join("worker.txt").exists());
    assert!(!ord.work().join("worker.txt").exists());

    let list_json = stdout(&ok(ord_command(&ord, &["agent", "list", "--json"])));
    let (run_id, ws_name) = parse_first_run_id_and_workspace(&list_json);
    assert_eq!(ws_name, "worker");
    let diff_text = stdout(&ok(ord_command(&ord, &["agent", "diff", &run_id[..8]])));
    assert!(diff_text.contains("+from-worker"), "{diff_text}");

    // `--isolated --base @--` starts from the v1 commit (two parents back from
    // empty working copy @, which sits on top of v2).
    let ws_base = ord.work().parent().unwrap().join("managed-base");
    let out = ok(ord_with_ws_dir(
        &ord,
        &ws_base,
        &[
            "agent",
            "--isolated",
            "--base",
            "@--",
            "--",
            "sh",
            "-c",
            "cp base.txt seen.txt",
        ],
    ));
    let kept_path = extract_kept_path(&stderr(&out));
    assert_eq!(
        fs::read_to_string(kept_path.join("seen.txt")).unwrap(),
        "v1\n"
    );
    ok(ord_command(&ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn agent_ephemeral_tears_down_cleanly_in_nongit_and_colocated_git() {
    // 1. Non-git repo.
    let ord = OrdHarness::new("agent-ephemeral-nongit");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    let ws_base = ord.work().parent().unwrap().join("ephemeral-nongit-ws");
    ok(ord_with_ws_dir(
        &ord,
        &ws_base,
        &[
            "agent",
            "--ephemeral",
            "-m",
            "ephemeral nongit",
            "--",
            "sh",
            "-c",
            "printf 'eph-nongit\\n' > eph.txt",
        ],
    ));

    let list_json = stdout(&ok(ord_command(&ord, &["agent", "list", "--json"])));
    let (run_id, ws_name) = parse_first_run_id_and_workspace(&list_json);
    assert!(ws_name.starts_with("agent-"));

    // Directory is deleted and workspace is forgotten from View.
    let expected_dir = ws_base.join(&ws_name);
    assert!(
        !expected_dir.exists(),
        "ephemeral workspace dir should be deleted: {}",
        expected_dir.display()
    );
    let ws_list = stdout(&ok(ord_command(&ord, &["workspace", "list"])));
    assert!(!ws_list.contains(&ws_name), "{ws_list}");

    // Signed history in the shared object store remains inspectable and valid.
    let prefix = &run_id[..8];
    let show_text = stdout(&ok(ord_command(&ord, &["agent", "show", prefix])));
    assert!(show_text.contains("eph.txt"), "{show_text}");
    let diff_text = stdout(&ok(ord_command(&ord, &["agent", "diff", prefix])));
    assert!(diff_text.contains("+eph-nongit"), "{diff_text}");
    ok(ord_command(&ord, &["verify"]));

    // 2. Colocated Git repo.
    let git_ord = colocated_repo("agent-ephemeral-git");
    fs::write(git_ord.work().join("init.txt"), b"init\n").unwrap();
    ok(ord_command(&git_ord, &["save", "-m", "initial git commit"]));
    let git_ws_base = git_ord.work().parent().unwrap().join("ephemeral-git-ws");
    ok(ord_with_ws_dir(
        &git_ord,
        &git_ws_base,
        &[
            "agent",
            "--ephemeral",
            "-m",
            "ephemeral git",
            "--",
            "sh",
            "-c",
            "printf 'eph-git\\n' > eph_git.txt",
        ],
    ));

    let git_list_json = stdout(&ok(ord_command(&git_ord, &["agent", "list", "--json"])));
    let (git_run_id, git_ws_name) = parse_first_run_id_and_workspace(&git_list_json);
    assert!(!git_ws_base.join(&git_ws_name).exists());
    let git_ws_list = stdout(&ok(ord_command(&git_ord, &["workspace", "list"])));
    assert!(!git_ws_list.contains(&git_ws_name), "{git_ws_list}");

    let worktrees =
        String::from_utf8_lossy(&git_ok(&git_ord, &["worktree", "list", "--porcelain"]))
            .into_owned();
    assert!(
        !worktrees.contains(&git_ws_name),
        "linked git worktree should be removed:\n{worktrees}"
    );
    let git_diff = stdout(&ok(ord_command(
        &git_ord,
        &["agent", "diff", &git_run_id[..8]],
    )));
    assert!(git_diff.contains("+eph-git"), "{git_diff}");
    ok(ord_command(&git_ord, &["verify"]));
}

#[cfg(unix)]
#[test]
fn agent_ephemeral_keeps_workspace_with_warning_when_finalization_fails() {
    let ord = OrdHarness::new("agent-ephemeral-fail");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    let ws_base = ord.work().parent().unwrap().join("ephemeral-fail-ws");
    let out = ord_with_ws_dir(
        &ord,
        &ws_base,
        &[
            "agent",
            "--ephemeral",
            "--scope",
            "allowed/**",
            "--on-scope-violation",
            "keep",
            "--",
            "sh",
            "-c",
            "printf 'unrecorded\\n' > forbidden.txt",
        ],
    )
    .output()
    .unwrap();

    assert!(!out.status.success(), "scope violation must fail");
    let err_text = stderr(&out);
    assert!(
        err_text.contains("keeping ephemeral workspace"),
        "expected warning keeping ephemeral workspace, got:\n{err_text}"
    );
    let kept_path = extract_kept_path(&err_text);
    assert!(
        kept_path.join("forbidden.txt").exists(),
        "unrecorded file must be preserved on disk at {}",
        kept_path.display()
    );
}

#[test]
fn workspace_forget_delete_enforces_safety_checks_and_cleans_up_colocated_git() {
    // 1. Non-git: unsnapshotted edits check, --force override, wrong-repo refusal,
    //    and active agent lock refusal.
    let ord = OrdHarness::new("ws-forget-delete");
    ok(ord_command(&ord, &["init", "--no-git"]));
    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    ok(ord_command(&ord, &["save", "-m", "initial"]));

    let w1 = ord.work().parent().unwrap().join("w1");
    ok(ord_command(
        &ord,
        &["workspace", "add", w1.to_str().unwrap(), "--name", "w1"],
    ));

    // Unsnapshotted edit blocks `--delete` without `--force`.
    fs::write(w1.join("dirty.txt"), b"unsaved\n").unwrap();
    let refused = ord_command(&ord, &["workspace", "forget", "w1", "--delete"])
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(
        stderr(&refused).contains("unsnapshotted"),
        "{}",
        stderr(&refused)
    );
    assert!(w1.exists(), "directory must not be deleted on refusal");

    // `--delete --force` removes View entry and directory.
    ok(ord_command(
        &ord,
        &["workspace", "forget", "w1", "--delete", "--force"],
    ));
    assert!(!w1.exists(), "w1 should be deleted with --delete --force");
    let ws_list = stdout(&ok(ord_command(&ord, &["workspace", "list"])));
    assert!(!ws_list.contains("w1:"), "{ws_list}");

    // Tampered `.ord/workspace` pointer pointing to a different repo is refused.
    let w2 = ord.work().parent().unwrap().join("w2");
    ok(ord_command(
        &ord,
        &["workspace", "add", w2.to_str().unwrap(), "--name", "w2"],
    ));
    let other_dir = ord.work().parent().unwrap().join("other-repo");
    fs::create_dir_all(other_dir.join(".ord")).unwrap();
    fs::write(
        w2.join(".ord/workspace"),
        format!("{}\nw2\n", other_dir.display()),
    )
    .unwrap();
    let bad_ptr = ord_command(&ord, &["workspace", "forget", "w2", "--delete", "--force"])
        .output()
        .unwrap();
    assert!(!bad_ptr.status.success());
    assert!(
        w2.exists(),
        "directory with mismatched .ord/workspace must never be deleted"
    );

    // Active agent lock in the target workspace blocks `--delete --force`.
    #[cfg(unix)]
    {
        let w3 = ord.work().parent().unwrap().join("w3");
        ok(ord_command(
            &ord,
            &["workspace", "add", w3.to_str().unwrap(), "--name", "w3"],
        ));
        let ready_file = w3.join(".ready-marker");
        let release_file = w3.join(".release-marker");
        let script = format!(
            "touch '{}' && while [ ! -f '{}' ]; do sleep 0.05; done",
            ready_file.display(),
            release_file.display()
        );
        let mut child = ord_command(
            &ord,
            &["agent", "--workspace", "w3", "--", "sh", "-c", &script],
        )
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .unwrap();

        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        while !ready_file.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        assert!(ready_file.exists(), "agent child did not reach ready state");

        let locked = ord_command(&ord, &["workspace", "forget", "w3", "--delete", "--force"])
            .output()
            .unwrap();
        let _ = fs::write(&release_file, b"go\n");
        let status = child.wait().unwrap();
        assert!(status.success(), "agent child should exit cleanly");

        assert!(!locked.status.success());
        assert!(
            stderr(&locked).contains("active agent run"),
            "{}",
            stderr(&locked)
        );
        assert!(w3.exists(), "locked workspace must not be deleted");

        // Now that the agent run has finished, clean `--delete` succeeds.
        ok(ord_command(
            &ord,
            &["workspace", "forget", "w3", "--delete", "--force"],
        ));
        assert!(!w3.exists());
    }

    // 2. Colocated Git repo: `--delete` removes View entry, disk dir, and linked worktree.
    let git_ord = colocated_repo("ws-forget-delete-git");
    fs::write(git_ord.work().join("init.txt"), b"init\n").unwrap();
    ok(ord_command(&git_ord, &["save", "-m", "initial git commit"]));
    let gw1 = git_ord.work().parent().unwrap().join("gw1");
    ok(ord_command(
        &git_ord,
        &["workspace", "add", gw1.to_str().unwrap(), "--name", "gw1"],
    ));
    let wt_before =
        String::from_utf8_lossy(&git_ok(&git_ord, &["worktree", "list", "--porcelain"]))
            .into_owned();
    assert!(wt_before.contains("gw1"), "{wt_before}");

    ok(ord_command(
        &git_ord,
        &["workspace", "forget", "gw1", "--delete"],
    ));
    assert!(!gw1.exists(), "gw1 directory should be deleted");
    let wt_after = String::from_utf8_lossy(&git_ok(&git_ord, &["worktree", "list", "--porcelain"]))
        .into_owned();
    assert!(!wt_after.contains("gw1"), "{wt_after}");

    // Attempting to forget/delete default is still refused.
    let def_out = run_ord_in(
        &git_ord,
        &git_ord.work(),
        &["workspace", "forget", "default", "--delete", "--force"],
    );
    assert!(!def_out.status.success());
    assert!(git_ord.work().exists());

    ok(ord_command(&git_ord, &["verify"]));
}
