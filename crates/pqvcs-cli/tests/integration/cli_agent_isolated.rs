//! Integration tests for `ord agent --isolated` and automatic promote-time
//! cleanup of ephemeral agent workspaces.

use crate::in_process_runner::OrdHarnessInProcessExt;
#[cfg(unix)]
use std::fs::{self, File, OpenOptions};
#[cfg(unix)]
use std::path::Path;
#[cfg(unix)]
use std::process::Command;

#[cfg(unix)]
use pqvcs_cli::keys::publish_delegation;
#[cfg(unix)]
use pqvcs_cli::ops::record;
use pqvcs_cli::ops::OpIndex;
use pqvcs_cli::repo::{LockMode, Repo};
#[cfg(unix)]
use pqvcs_cli_engine::commands::run_meta::{read_run_metadata, RunMetadata};
#[cfg(unix)]
use pqvcs_kernel::clock::{Clock, SystemClock};
#[cfg(unix)]
use pqvcs_kernel::crypto::KeyPair;
#[cfg(unix)]
use pqvcs_kernel::record::{op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord};

use pqvcs_cli_test_support::{current_view, init_repo, OrdHarness};

#[cfg(unix)]
fn find_run_id_by_workload(ord: &OrdHarness, workload: &str) -> String {
    let out = ord.run_in_process(["agent", "list", "--json"]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let json = String::from_utf8(out.stdout).unwrap();
    let needle = format!("\"workload\":\"{workload}\"");
    let pos = json
        .find(&needle)
        .unwrap_or_else(|| panic!("workload {workload} not found in {json}"));
    let prefix = &json[..pos];
    let run_key = "\"run_id\":\"";
    let start = prefix
        .rfind(run_key)
        .unwrap_or_else(|| panic!("run_id before {workload} not found in {json}"))
        + run_key.len();
    let rest = &prefix[start..];
    let end = rest.find('"').unwrap();
    rest[..end].to_owned()
}

fn workspace_names_in_view(ord: &OrdHarness) -> Vec<String> {
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let (idx, _) = OpIndex::open_read_only(&repo).unwrap();
    let view = current_view(&repo, &idx);
    let mut names: Vec<String> = view
        .workspaces()
        .iter()
        .map(|(name, _)| String::from_utf8_lossy(name).into_owned())
        .collect();
    if names.is_empty() {
        names.push("default".to_owned());
    }
    names.sort();
    names
}

#[cfg(unix)]
fn start_active_lock_in_workspace(ord: &OrdHarness, work_dir: &Path, run: [u8; 16]) -> File {
    let run_hex = hex::encode(run);
    let repo = Repo::open(work_dir, LockMode::Write).unwrap();
    let (mut idx, _) = OpIndex::open(&repo).unwrap();
    let key_store = pqvcs_keystore::KeyStore::file(ord.key_dir());
    let verified = pqvcs_cli::keys::ensure_key_store_outside_repo(repo.root(), &key_store).unwrap();
    let mut stderr = std::io::sink();
    let device = pqvcs_cli::keys::device_signer_verified(&repo, &verified, &mut stderr).unwrap();
    let pqvcs_cli::keys::Signer::Device(device_key) = &device else {
        panic!("expected device signer");
    };
    let profile = repo.config().profile;
    let (agent_key, _) = KeyPair::generate_exportable(profile).unwrap();
    let now = SystemClock.now();
    let delegation = DelegationRecord {
        delegator: device_key.key_id(),
        agent_public_key: agent_key.public().clone(),
        workload: b"local:locker".to_vec(),
        agent_run: run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo.config().repository.to_vec(),
            patterns: vec![b"**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(1_000),
        expiry: now.saturating_add(3_600_000),
    };
    let signed = SignedRecord::sign(&delegation, device_key, profile).unwrap();
    publish_delegation(&repo, &run, &signed, device_key.public()).unwrap();
    let agent = pqvcs_cli::keys::Signer::Agent {
        key: agent_key,
        delegation_id: signed.entry_id(repo.config().hash),
        delegation: signed,
        run,
    };
    let view = current_view(&repo, &idx);
    record(
        &repo,
        &mut idx,
        &agent,
        op_type::RUN_START,
        &view,
        &[],
        None,
    )
    .unwrap();
    let ws_name = repo.workspace_name().to_owned();
    let meta = RunMetadata {
        workspace_name: Some(ws_name),
        ephemeral_workspace: false,
        ..RunMetadata::default()
    };
    pqvcs_cli_engine::commands::run_meta::write_run_metadata(&repo, &run, &meta).unwrap();
    drop(idx);
    drop(repo);

    let dir = ord.work().join(".ord/runs").join(&run_hex);
    fs::create_dir_all(&dir).unwrap();
    let active = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(dir.join("active"))
        .unwrap();
    active.try_lock().unwrap();
    active
}

#[cfg(unix)]
#[test]
fn isolated_agent_run_provisions_workspace_records_metadata_and_isolates_primary() {
    let ord = OrdHarness::shared("agent-isolated-basic");
    init_repo(&ord);

    fs::write(ord.work().join("base.txt"), b"v1\n").unwrap();
    let save1 = ord.run_in_process(["save", "-m", "v1"]);
    assert_eq!(save1.status.code(), Some(0));

    fs::write(ord.work().join("base.txt"), b"v2\n").unwrap();
    let save2 = ord.run_in_process(["save", "-m", "v2"]);
    assert_eq!(save2.status.code(), Some(0));

    // --workspace / --base without --isolated must be rejected by CLI parsing.
    let bad_ws = ord.run_in_process(["agent", "--workspace", "foo", "--", "true"]);
    assert_ne!(bad_ws.status.code(), Some(0));
    let bad_base = ord.run_in_process(["agent", "--base", "@-", "--", "true"]);
    assert_ne!(bad_base.status.code(), Some(0));

    // Run isolated agent with default auto-generated workspace name.
    let run_auto = ord.run_in_process([
        "agent",
        "--isolated",
        "--name",
        "iso-auto",
        "--",
        "sh",
        "-c",
        "printf 'isolated-edit\\n' > iso.txt && pwd",
    ]);
    assert_eq!(
        run_auto.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run_auto.stderr)
    );
    let stderr_auto = String::from_utf8_lossy(&run_auto.stderr);
    assert!(
        stderr_auto.contains("isolated workspace"),
        "expected workspace creation notice on stderr: {stderr_auto}"
    );
    let normalized_stderr_auto = stderr_auto.replace('\\', "/");
    assert!(
        normalized_stderr_auto.contains(".ord/agent-workspaces/agent-"),
        "expected managed workspace path on stderr: {stderr_auto}"
    );
    // Primary working copy must be untouched.
    assert!(!ord.work().join("iso.txt").exists());
    assert_eq!(fs::read(ord.work().join("base.txt")).unwrap(), b"v2\n");

    let run_id_hex = find_run_id_by_workload(&ord, "local:iso-auto");
    let run_bytes: [u8; 16] = hex::decode(&run_id_hex).unwrap().try_into().unwrap();
    let repo = Repo::open(&ord.work(), LockMode::Read).unwrap();
    let meta = read_run_metadata(&repo, &run_bytes);
    let ws_name = meta.workspace_name.as_deref().expect("workspace_name");
    assert!(ws_name.starts_with("agent-"), "ws_name={ws_name}");
    assert!(
        meta.ephemeral_workspace,
        "expected ephemeral_workspace=true"
    );
    let expected_ws_root = ord.work().join(".ord/agent-workspaces").join(ws_name);
    assert!(expected_ws_root.join("iso.txt").exists());
    assert_eq!(
        fs::read_to_string(expected_ws_root.join("iso.txt")).unwrap(),
        "isolated-edit\n"
    );
    drop(repo);

    // Run isolated agent with explicit --workspace and --base @-- (v1).
    let run_custom = ord.run_in_process([
        "agent",
        "--isolated",
        "--workspace",
        "exp-v1",
        "--base",
        "@--",
        "--name",
        "iso-v1",
        "--",
        "sh",
        "-c",
        "cat base.txt > seen.txt",
    ]);
    assert_eq!(
        run_custom.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run_custom.stderr)
    );
    let custom_root = ord.work().join(".ord/agent-workspaces/exp-v1");
    assert_eq!(
        fs::read_to_string(custom_root.join("seen.txt")).unwrap(),
        "v1\n"
    );
    assert!(!ord.work().join("seen.txt").exists());
}

#[test]
fn isolated_agent_launch_failure_rolls_back_ephemeral_workspace() {
    let ord = OrdHarness::shared("agent-isolated-rollback");
    init_repo(&ord);

    let out = ord.run_in_process([
        "agent",
        "--isolated",
        "--workspace",
        "doomed-ws",
        "--",
        "/nonexistent-ord-agent-executable-for-test",
    ]);
    assert_ne!(out.status.code(), Some(0));

    // Ephemeral workspace must be completely cleaned up on launch failure.
    assert!(!ord
        .work()
        .join(".ord")
        .join("agent-workspaces")
        .join("doomed-ws")
        .exists());
    assert!(!ord
        .work()
        .join(".ord")
        .join("workspaces")
        .join("doomed-ws")
        .exists());
    assert_eq!(workspace_names_in_view(&ord), vec!["default".to_owned()]);
}

#[cfg(unix)]
#[test]
fn isolated_agent_compare_and_promote_cleanup_dry_run_and_keep_opt_out() {
    let ord = OrdHarness::shared("agent-isolated-promote");
    init_repo(&ord);

    fs::write(ord.work().join("shared.txt"), b"base\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0));

    // Launch two isolated runs.
    let run_a_out = ord.run_in_process([
        "agent",
        "--isolated",
        "--workspace",
        "attempt-a",
        "--name",
        "bot-a",
        "--",
        "sh",
        "-c",
        "printf 'winner\\n' > shared.txt && printf 'a\\n' > only_a.txt",
    ]);
    assert_eq!(
        run_a_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run_a_out.stderr)
    );

    let run_b_out = ord.run_in_process([
        "agent",
        "--isolated",
        "--workspace",
        "attempt-b",
        "--name",
        "bot-b",
        "--",
        "sh",
        "-c",
        "printf 'loser\\n' > shared.txt && printf 'b\\n' > only_b.txt",
    ]);
    assert_eq!(
        run_b_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run_b_out.stderr)
    );

    let run_a = find_run_id_by_workload(&ord, "local:bot-a");
    let run_b = find_run_id_by_workload(&ord, "local:bot-b");
    let ws_a = ord.work().join(".ord/agent-workspaces/attempt-a");
    let ws_b = ord.work().join(".ord/agent-workspaces/attempt-b");
    assert!(ws_a.exists() && ws_b.exists());

    // Compare both isolated runs.
    let cmp = ord.run_in_process(["agent", "compare", &run_a[..8], &run_b[..8]]);
    assert_eq!(
        cmp.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&cmp.stderr)
    );
    let cmp_stdout = String::from_utf8_lossy(&cmp.stdout);
    assert!(cmp_stdout.contains("shared.txt"), "{cmp_stdout}");

    // Dry-run promote previews ephemeral workspace removals in human & JSON output without mutating disk.
    let dry_human = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--save",
        "-m",
        "Adopt A",
        "--discard",
        &run_b[..8],
        "--dry-run",
    ]);
    assert_eq!(
        dry_human.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&dry_human.stderr)
    );
    let dry_text = String::from_utf8_lossy(&dry_human.stdout);
    assert!(
        dry_text.contains("would remove ephemeral workspace attempt-a"),
        "{dry_text}"
    );
    assert!(
        dry_text.contains("would remove ephemeral workspace attempt-b"),
        "{dry_text}"
    );
    assert!(ws_a.exists() && ws_b.exists());

    let dry_json = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--save",
        "-m",
        "Adopt A",
        "--discard",
        &run_b[..8],
        "--dry-run",
        "--json",
    ]);
    assert_eq!(dry_json.status.code(), Some(0));
    let dry_json_text = String::from_utf8(dry_json.stdout).unwrap();
    assert!(
        dry_json_text.contains("\"keep_workspaces\":false"),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"name\":\"attempt-a\""),
        "{dry_json_text}"
    );
    assert!(
        dry_json_text.contains("\"name\":\"attempt-b\""),
        "{dry_json_text}"
    );
    assert!(ws_a.exists() && ws_b.exists());

    // Promote with --keep-workspaces preserves both ephemeral workspaces.
    let keep_out = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--keep-workspaces",
        "--json",
    ]);
    assert_eq!(
        keep_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&keep_out.stderr)
    );
    let keep_json = String::from_utf8(keep_out.stdout).unwrap();
    assert!(
        keep_json.contains("\"keep_workspaces\":true"),
        "{keep_json}"
    );
    assert!(
        keep_json.contains("\"removed_workspaces\":[]"),
        "{keep_json}"
    );
    assert!(ws_a.exists() && ws_b.exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "winner\n"
    );

    // Promote without --keep-workspaces removes both ephemeral workspaces cleanly.
    let live_out = ord.run_in_process([
        "agent",
        "promote",
        &run_a[..8],
        "--save",
        "-m",
        "Adopt A",
        "--discard",
        &run_b[..8],
        "--json",
    ]);
    assert_eq!(
        live_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&live_out.stderr)
    );
    let live_json = String::from_utf8(live_out.stdout).unwrap();
    assert!(
        live_json.contains("\"keep_workspaces\":false"),
        "{live_json}"
    );
    assert!(live_json.contains("\"name\":\"attempt-a\""), "{live_json}");
    assert!(live_json.contains("\"name\":\"attempt-b\""), "{live_json}");
    assert!(!ws_a.exists(), "attempt-a should be removed from disk");
    assert!(!ws_b.exists(), "attempt-b should be removed from disk");
    assert!(!ord.work().join(".ord/workspaces/attempt-a").exists());
    assert!(!ord.work().join(".ord/workspaces/attempt-b").exists());
    assert_eq!(workspace_names_in_view(&ord), vec!["default".to_owned()]);
    assert_eq!(
        fs::read_to_string(ord.work().join("shared.txt")).unwrap(),
        "winner\n"
    );
    assert!(ord.work().join("only_a.txt").exists());
    assert!(!ord.work().join("only_b.txt").exists());
}

#[cfg(unix)]
#[test]
fn promote_preserves_user_managed_workspace_and_refuses_active_lock() {
    let ord = OrdHarness::shared("agent-isolated-safety");
    init_repo(&ord);

    fs::write(ord.work().join("file.txt"), b"base\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "base"]);
    assert_eq!(save.status.code(), Some(0));

    // 1. User-managed workspace created via `ord workspace add` must NOT be removed by promote.
    let manual_dir = ord.work().parent().unwrap().join("manual-ws");
    let add = ord.run_in_process([
        "workspace",
        "add",
        manual_dir.to_str().unwrap(),
        "--name",
        "manual",
    ]);
    assert_eq!(
        add.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&add.stderr)
    );
    let manual_file = manual_dir.join("file.txt");
    let manual_cmd = format!("printf 'from-manual\\n' > '{}'", manual_file.display());
    let manual_run = ord.run_in_process_in(
        &manual_dir,
        [
            "agent",
            "--name",
            "manual-bot",
            "--",
            "sh",
            "-c",
            &manual_cmd,
        ],
    );
    assert_eq!(
        manual_run.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&manual_run.stderr)
    );
    let manual_id = find_run_id_by_workload(&ord, "local:manual-bot");
    let promote_manual = ord.run_in_process(["agent", "promote", &manual_id[..8], "--json"]);
    assert_eq!(
        promote_manual.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&promote_manual.stderr)
    );
    let manual_json = String::from_utf8(promote_manual.stdout).unwrap();
    assert!(
        manual_json.contains("\"removed_workspaces\":[]"),
        "{manual_json}"
    );
    assert!(
        manual_dir.exists(),
        "user-managed workspace must stay intact"
    );
    assert!(workspace_names_in_view(&ord).contains(&"manual".to_owned()));

    // 2. Ephemeral workspace with another live agent run lock must refuse cleanup safely.
    let iso_run = ord.run_in_process([
        "agent",
        "--isolated",
        "--workspace",
        "busy-ephemeral",
        "--name",
        "busy-bot",
        "--",
        "sh",
        "-c",
        "printf 'from-busy\\n' > file.txt",
    ]);
    assert_eq!(iso_run.status.code(), Some(0));
    let busy_id = find_run_id_by_workload(&ord, "local:busy-bot");
    let busy_ws_dir = ord.work().join(".ord/agent-workspaces/busy-ephemeral");

    // Hold a live run lock in `busy-ephemeral`.
    let active_lock = start_active_lock_in_workspace(&ord, &busy_ws_dir, [0xEE; 16]);

    // Both `ord agent promote` and `ord workspace remove` must refuse while lock is held.
    let promote_busy = ord.run_in_process(["agent", "promote", &busy_id[..8]]);
    assert_ne!(promote_busy.status.code(), Some(0));
    let promote_err = String::from_utf8_lossy(&promote_busy.stderr);
    assert!(
        promote_err.contains("active agent run"),
        "expected active agent run refusal: {promote_err}"
    );
    assert!(busy_ws_dir.exists(), "locked workspace must remain intact");

    let remove_busy = ord.run_in_process(["workspace", "remove", "busy-ephemeral", "--force"]);
    assert_ne!(remove_busy.status.code(), Some(0));
    let remove_err = String::from_utf8_lossy(&remove_busy.stderr);
    assert!(
        remove_err.contains("active agent run"),
        "expected active agent run refusal on workspace remove: {remove_err}"
    );
    assert!(busy_ws_dir.exists());

    drop(active_lock);
}

#[cfg(unix)]
#[test]
fn isolated_agent_colocated_git_worktree_parity_and_promote_cleanup() {
    let ord = OrdHarness::shared("agent-isolated-colocated");

    // Initialize a colocated Git + Ordinality repository.
    let git_init = Command::new("git")
        .args(["init", "-q"])
        .current_dir(ord.work())
        .status()
        .expect("git init");
    assert!(git_init.success());
    for args in [
        ["config", "user.name", "Test User"],
        ["config", "user.email", "test@example.test"],
    ] {
        let status = Command::new("git")
            .args(args)
            .current_dir(ord.work())
            .status()
            .expect("git config");
        assert!(status.success());
    }
    fs::write(ord.work().join("README.md"), b"hello\n").unwrap();
    assert!(Command::new("git")
        .args(["add", "README.md"])
        .current_dir(ord.work())
        .status()
        .unwrap()
        .success());
    assert!(Command::new("git")
        .args(["commit", "-q", "-m", "initial"])
        .current_dir(ord.work())
        .status()
        .unwrap()
        .success());

    let init = ord.run_in_process(["init"]);
    assert_eq!(
        init.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    // Run isolated agent in colocated repo.
    let run_out = ord.run_in_process([
        "agent",
        "--isolated",
        "--workspace",
        "git-iso",
        "--name",
        "git-bot",
        "--",
        "sh",
        "-c",
        "printf 'colocated-edit\\n' > README.md",
    ]);
    assert_eq!(
        run_out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&run_out.stderr)
    );

    let ws_root = ord.work().join(".ord/agent-workspaces/git-iso");
    assert!(
        ws_root.join(".git").is_file(),
        "expected linked .git file in isolated workspace"
    );
    let wt_list_before = Command::new("git")
        .args(["worktree", "list", "--porcelain"])
        .current_dir(ord.work())
        .output()
        .expect("git worktree list");
    let wt_before_str = String::from_utf8_lossy(&wt_list_before.stdout);
    assert!(
        wt_before_str.contains("git-iso"),
        "expected git-iso in git worktree list:\n{wt_before_str}"
    );

    // Promote should clean up both the Ordinality workspace and the linked Git worktree.
    let run_id = find_run_id_by_workload(&ord, "local:git-bot");
    let promote = ord.run_in_process(["agent", "promote", &run_id[..8], "--save", "-m", "Adopt"]);
    assert_eq!(
        promote.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&promote.stderr)
    );
    assert!(!ws_root.exists());
    assert_eq!(workspace_names_in_view(&ord), vec!["default".to_owned()]);

    let wt_list_after = Command::new("git")
        .args(["worktree", "list", "--porcelain"])
        .current_dir(ord.work())
        .output()
        .expect("git worktree list");
    let wt_after_str = String::from_utf8_lossy(&wt_list_after.stdout);
    assert!(
        !wt_after_str.contains("git-iso"),
        "expected git-iso to be removed from git worktree list:\n{wt_after_str}"
    );
}
