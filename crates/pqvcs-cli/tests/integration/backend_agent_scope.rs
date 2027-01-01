//! Integration tests for delegated agent path-scope enforcement across
//! colocated Git branch imports and writing CLI pre-snapshots.

use std::ffi::OsStr;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_kernel::clock::{Clock, SystemClock};
use pqvcs_kernel::crypto::{KeyPair, Profile};
use pqvcs_kernel::encoding::Canonical;
use pqvcs_kernel::record::{
    op_type, ActionType, DelegationRecord, DelegationScope, SignedRecord, StoredRecord,
};

use crate::backend_agent::{
    indexed_ops, init_repository, operation_records, ord_with_private_key_dir,
};
use pqvcs_cli_test_support::{binary, OrdHarness};

/// Extracts the `STATUS` column token from each data row of `ord agent list`
/// table output so status assertions cannot be tripped by random hex run IDs
/// (for example a run ID containing `"dead"`).
pub(crate) fn agent_list_statuses(list_stdout: &str) -> Vec<&str> {
    let mut lines = list_stdout.lines();
    let header = lines.next().unwrap_or_default();
    assert_eq!(
        header.split_whitespace().nth(1),
        Some("STATUS"),
        "expected `ord agent list` table header, got:\n{list_stdout}"
    );
    lines
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            line.split_whitespace().nth(1).unwrap_or_else(|| {
                panic!("expected STATUS column in `ord agent list` row: {line:?}\n{list_stdout}")
            })
        })
        .collect()
}

#[test]
fn agent_list_statuses_ignores_hex_run_id_containing_dead() {
    let table = "\
RUN       STATUS  STARTED               ENDED                 DURATION  OPS    WORKLOAD            SUMMARY
c853dead  ended   2026-04-20T00:00:00Z  2026-04-20T00:00:01Z  1s        1 op   local:scoped-agent  scope-deny
";
    assert_eq!(agent_list_statuses(table), vec!["ended"]);
}

fn scoped_agent_command(
    ord: &OrdHarness,
    mode: &str,
    scopes: &[&str],
    deny_paths: &[&str],
) -> Command {
    let test_exe = std::env::current_exe().unwrap();
    let mut cmd = ord.command([
        "agent",
        "--name",
        "scoped-tester",
        "--hours",
        "1",
        "--allow-env",
        "ORD_AGENT_CHILD_MODE",
        "--allow-env",
        "ORD_AGENT_CHILD_WORK",
    ]);
    for scope in scopes {
        cmd.args(["--scope", scope]);
    }
    if !deny_paths.is_empty() {
        // Tests with `--deny-path` deliberately write to denied paths to verify
        // post-hoc `ord agent` scope refusal (git branch import / CLI pre-snapshot),
        // which macOS Seatbelt would otherwise block with EPERM before `ord agent` checks.
        cmd.args(["--sandbox", "off"]);
    }
    for deny in deny_paths {
        cmd.args(["--deny-path", deny]);
    }
    cmd.args([
        "--",
        test_exe.to_str().unwrap(),
        "--exact",
        "backend_agent_scope::child_helper",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ])
    .env("ORD_AGENT_CHILD_MODE", mode)
    .env("ORD_AGENT_CHILD_WORK", ord.work());
    cmd
}

#[test]
#[ignore]
fn child_helper() {
    let Ok(mode) = std::env::var("ORD_AGENT_CHILD_MODE") else {
        return;
    };
    let work = PathBuf::from(std::env::var("ORD_AGENT_CHILD_WORK").unwrap());
    match mode.as_str() {
        "scope-colocated-git-branch" => scope_colocated_git_branch_child(&work),
        "scope-writing-cli-presnapshot" => scope_writing_cli_presnapshot_child(&work),
        "policy-active-run-check" => policy_active_run_check_child(&work),
        other => panic!("unknown child mode {other}"),
    }
}

fn policy_active_run_check_child(work: &Path) {
    let run_id = std::env::var("ORD_AGENT_RUN").expect("ORD_AGENT_RUN should be set");
    let ops_before = operation_records(work).len();

    // 1. Live active-run text output reflects CLI overrides, not static defaults.
    let text_out = crate::backend_agent_sandbox_helpers::command_output(
        Command::new(binary())
            .args([
                "agent",
                "policy",
                "--check-path",
                "src/lib.rs",
                "--check-path",
                "src/secrets/key.txt",
                "--check-path",
                "docs/readme.md",
            ])
            .current_dir(work),
    )
    .unwrap();
    assert_eq!(
        text_out.status.code(),
        Some(0),
        "agent policy text failed: {}",
        String::from_utf8_lossy(&text_out.stderr)
    );
    let text = String::from_utf8_lossy(&text_out.stdout);
    assert!(
        text.contains("active_run:") && text.contains("true"),
        "{text}"
    );
    assert!(text.contains(&run_id), "{text}");
    assert!(text.contains("local:scoped-tester"), "{text}");
    assert!(
        text.contains("keep") && text.contains("(active_run)"),
        "{text}"
    );
    assert!(
        text.contains("src/**") && text.contains("src/secrets/**"),
        "{text}"
    );
    assert!(
        text.contains("allow") && text.contains("src/lib.rs"),
        "{text}"
    );
    assert!(
        text.contains("deny")
            && text.contains("src/secrets/key.txt")
            && text.contains("(out_of_scope)"),
        "{text}"
    );
    assert!(text.contains("docs/readme.md"), "{text}");

    // 2. Live active-run JSON output includes run metadata and per-path verdicts.
    let json_out = crate::backend_agent_sandbox_helpers::command_output(
        Command::new(binary())
            .args([
                "agent",
                "policy",
                "--json",
                "--check-path",
                "./src/lib.rs",
                "--check-path",
                "src/secrets/key.txt",
            ])
            .current_dir(work),
    )
    .unwrap();
    assert_eq!(
        json_out.status.code(),
        Some(0),
        "agent policy json failed: {}",
        String::from_utf8_lossy(&json_out.stderr)
    );
    let json = String::from_utf8_lossy(&json_out.stdout);
    assert!(json.contains("\"command\":\"agent policy\""), "{json}");
    assert!(json.contains("\"active_run\":true"), "{json}");
    assert!(json.contains(&format!("\"run_id\":\"{run_id}\"")), "{json}");
    assert!(
        json.contains("\"workload\":\"local:scoped-tester\""),
        "{json}"
    );
    assert!(json.contains("\"name\":\"scoped-tester\""), "{json}");
    assert!(json.contains("\"expired\":false"), "{json}");
    assert!(json.contains("\"on_scope_violation\":\"keep\""), "{json}");
    assert!(json.contains("\"scope\":[\"src/**\"]"), "{json}");
    assert!(
        json.contains("\"deny_paths\":[\"src/secrets/**\"]"),
        "{json}"
    );
    assert!(
        json.contains("{\"path\":\"src/lib.rs\",\"allowed\":true,\"reason\":\"allowed\"}"),
        "{json}"
    );
    assert!(
        json.contains(
            "{\"path\":\"src/secrets/key.txt\",\"allowed\":false,\"reason\":\"out_of_scope\"}"
        ),
        "{json}"
    );

    // 3. Explicit `--profile` inside an active run inspects the named static profile.
    let prof_out = crate::backend_agent_sandbox_helpers::command_output(
        Command::new(binary())
            .args([
                "agent",
                "policy",
                "--profile",
                "docs",
                "--json",
                "--check-path",
                "docs/guide.md",
                "--check-path",
                "src/lib.rs",
            ])
            .current_dir(work),
    )
    .unwrap();
    assert_eq!(
        prof_out.status.code(),
        Some(0),
        "agent policy --profile failed: {}",
        String::from_utf8_lossy(&prof_out.stderr)
    );
    let prof_json = String::from_utf8_lossy(&prof_out.stdout);
    assert!(!prof_json.contains("\"active_run\":true"), "{prof_json}");
    assert!(prof_json.contains("\"profile\":\"docs\""), "{prof_json}");
    assert!(
        prof_json.contains("{\"path\":\"docs/guide.md\",\"allowed\":true,\"reason\":\"allowed\"}"),
        "{prof_json}"
    );
    assert!(
        prof_json
            .contains("{\"path\":\"src/lib.rs\",\"allowed\":false,\"reason\":\"out_of_scope\"}"),
        "{prof_json}"
    );

    // Read-only guarantee: no new operations recorded.
    assert_eq!(
        operation_records(work).len(),
        ops_before,
        "ord agent policy mutated oplog"
    );
}

fn scope_colocated_git_branch_child(work: &Path) {
    let git = |args: &[&str]| {
        let out = crate::backend_agent_sandbox_helpers::command_output(
            Command::new("git").args(args).current_dir(work),
        )
        .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["checkout", "-b", "probe"]);
    fs::create_dir_all(work.join("secret")).unwrap();
    fs::write(work.join("secret/note.txt"), b"ok\n").unwrap();
    git(&["add", "secret/note.txt"]);
    git(&["commit", "-m", "out-of-scope-probe"]);
    git(&["checkout", "-"]);
}

fn scope_writing_cli_presnapshot_child(work: &Path) {
    fs::create_dir_all(work.join("secret")).unwrap();
    fs::write(work.join("secret/bypass.txt"), b"bypass\n").unwrap();
    let ops_before = operation_records(work).len();

    for args in [vec!["duplicate", "main"], vec!["restore", "src/main.rs"]] {
        let out = crate::backend_agent_sandbox_helpers::command_output(
            Command::new(binary()).args(&args).current_dir(work),
        )
        .unwrap();
        assert_eq!(
            out.status.code(),
            Some(1),
            "expected scope refusal for {:?}: stdout={}, stderr={}",
            args,
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(
            stderr.contains("secret/bypass.txt"),
            "unexpected stderr for {:?}: {stderr}",
            args
        );
        assert_eq!(
            operation_records(work).len(),
            ops_before,
            "oplog mutated by {:?}",
            args
        );
    }

    let patch = "\
--- a/src/main.rs
+++ b/src/main.rs
@@ -1 +1 @@
-fn main() {}
+fn main() { println!(\"hi\"); }
";
    let mut apply_child = Command::new(binary())
        .args(["apply"])
        .current_dir(work)
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    apply_child
        .stdin
        .take()
        .unwrap()
        .write_all(patch.as_bytes())
        .unwrap();
    let apply_out = apply_child.wait_with_output().unwrap();
    assert_eq!(
        apply_out.status.code(),
        Some(1),
        "expected scope refusal for ord apply: stdout={}, stderr={}",
        String::from_utf8_lossy(&apply_out.stdout),
        String::from_utf8_lossy(&apply_out.stderr)
    );
    let apply_stderr = String::from_utf8_lossy(&apply_out.stderr);
    assert!(
        apply_stderr.contains("secret/bypass.txt"),
        "unexpected stderr for ord apply: {apply_stderr}"
    );
    assert_eq!(
        operation_records(work).len(),
        ops_before,
        "oplog mutated by ord apply"
    );
}

#[test]
fn agent_refuses_colocated_git_branch_import_touching_denied_path() {
    let ord = ord_with_private_key_dir("agent-colocated-git-scope");
    let work = ord.work();
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(&work)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {:?} failed: {}",
            args,
            String::from_utf8_lossy(&out.stderr)
        );
    };
    git(&["init", "-b", "main"]);
    git(&["config", "user.name", "Test"]);
    git(&["config", "user.email", "test@example.com"]);
    fs::create_dir_all(work.join("src")).unwrap();
    fs::write(work.join("src/main.rs"), b"fn main() {}\n").unwrap();
    git(&["add", "src/main.rs"]);
    git(&["commit", "-m", "initial"]);

    let init = ord.run_in_process(["init"]);
    assert_eq!(
        init.status.code(),
        Some(0),
        "ord init failed: {}",
        String::from_utf8_lossy(&init.stderr)
    );

    let out = scoped_agent_command(
        &ord,
        "scope-colocated-git-branch",
        &["src/**"],
        &["secret/**"],
    )
    .output()
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected agent refusal for out-of-scope git branch: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("secret/note.txt"), "{stderr}");

    let ops = indexed_ops(&work);
    let agent_ops: Vec<u64> = ops
        .iter()
        .filter(|op| op.run.is_some())
        .map(|op| op.op_type)
        .collect();
    assert_eq!(
        agent_ops,
        vec![op_type::RUN_START, op_type::RUN_END],
        "expected no GIT_IMPORT under agent key, got {agent_ops:?}"
    );

    let list = ord.run_in_process(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    let statuses = agent_list_statuses(&list_stdout);
    assert_eq!(statuses, vec!["ended"], "{list_stdout}");

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_refuses_writing_cli_presnapshots_touching_denied_path() {
    let ord = ord_with_private_key_dir("agent-presnapshot-scope");
    init_repository(&ord);
    fs::create_dir_all(ord.work().join("src")).unwrap();
    fs::write(ord.work().join("src/main.rs"), b"fn main() {}\n").unwrap();
    let baseline = ord.run_in_process(["save", "-m", "baseline"]);
    assert_eq!(
        baseline.status.code(),
        Some(0),
        "baseline save failed: {}",
        String::from_utf8_lossy(&baseline.stderr)
    );

    let out = scoped_agent_command(
        &ord,
        "scope-writing-cli-presnapshot",
        &["src/**"],
        &["secret/**"],
    )
    .output()
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(1),
        "expected agent refusal: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("secret/bypass.txt"), "{stderr}");

    let ops = indexed_ops(&ord.work());
    let agent_ops: Vec<u64> = ops
        .iter()
        .filter(|op| op.run.is_some())
        .map(|op| op.op_type)
        .collect();
    assert_eq!(
        agent_ops,
        vec![op_type::RUN_START, op_type::RUN_END],
        "expected no agent snapshot/write ops, got {agent_ops:?}"
    );

    let verify = ord.run_in_process(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}

#[test]
fn agent_policy_reports_active_run_guardrails_and_evaluates_check_paths() {
    let ord = ord_with_private_key_dir("agent-policy-active-run");
    init_repository(&ord);

    // Configure a named static profile `docs` to verify explicit `--profile` lookups
    // both outside and inside an active run.
    for args in [
        [
            "config",
            "set",
            "--local",
            "agent.profile.docs.scope",
            "docs/**",
        ],
        [
            "config",
            "set",
            "--local",
            "agent.profile.docs.deny_paths",
            "docs/internal/**",
        ],
    ] {
        let r = ord.run_in_process(args);
        assert_eq!(
            r.status.code(),
            Some(0),
            "{}",
            String::from_utf8_lossy(&r.stderr)
        );
    }

    // Outside an active run: static `--profile` + `--check-path` works read-only.
    let static_check = ord.run_in_process([
        "agent",
        "policy",
        "--profile",
        "docs",
        "--json",
        "--check-path",
        "docs/guide.md",
        "--check-path",
        "docs/internal/secret.md",
        "--check-path",
        "src/lib.rs",
    ]);
    assert_eq!(
        static_check.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&static_check.stderr)
    );
    let static_json = String::from_utf8_lossy(&static_check.stdout);
    assert!(!static_json.contains("\"active_run\""), "{static_json}");
    assert!(
        static_json.contains("\"profile\":\"docs\""),
        "{static_json}"
    );
    assert!(
        static_json
            .contains("{\"path\":\"docs/guide.md\",\"allowed\":true,\"reason\":\"allowed\"}"),
        "{static_json}"
    );
    assert!(
        static_json.contains(
            "{\"path\":\"docs/internal/secret.md\",\"allowed\":false,\"reason\":\"out_of_scope\"}"
        ),
        "{static_json}"
    );
    assert!(
        static_json
            .contains("{\"path\":\"src/lib.rs\",\"allowed\":false,\"reason\":\"out_of_scope\"}"),
        "{static_json}"
    );

    // Inside an active run with CLI overrides (`--scope`, `--deny-path`, `--on-scope-violation keep`).
    let test_exe = std::env::current_exe().unwrap();
    let mut cmd = ord.command([
        "agent",
        "--name",
        "scoped-tester",
        "--hours",
        "1",
        "--scope",
        "src/**",
        "--deny-path",
        "src/secrets/**",
        "--on-scope-violation",
        "keep",
        "--",
        test_exe.to_str().unwrap(),
        "--exact",
        "backend_agent_scope::child_helper",
        "--ignored",
        "--nocapture",
        "--test-threads=1",
    ]);
    cmd.env("ORD_AGENT_CHILD_MODE", "policy-active-run-check")
        .env("ORD_AGENT_CHILD_WORK", ord.work());
    let out = cmd.output().unwrap();
    assert_eq!(
        out.status.code(),
        Some(0),
        "active run policy check failed: stdout={}, stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn agent_policy_handles_expired_delegation_and_invalid_agent_env() {
    let ord = ord_with_private_key_dir("agent-policy-expired");
    init_repository(&ord);

    // 1. Invalid `ORD_AGENT_RUN` fails closed with `agent_env`.
    let bad_env = ord.run_in_process_with_env(
        &ord.work(),
        ["agent", "policy", "--json"],
        &[
            ("ORD_AGENT_RUN", Some(OsStr::new("not-valid-hex"))),
            ("ORD_AGENT_KEY", Some(OsStr::new("dummy-key"))),
        ],
    );
    assert_eq!(bad_env.status.code(), Some(1));
    let bad_stderr = String::from_utf8_lossy(&bad_env.stderr);
    assert!(
        bad_stderr.contains("\"kind\":\"agent_environment\""),
        "{bad_stderr}"
    );

    // 2. Unknown run ID fails closed with `unknown_run`.
    let missing_run = hex::encode([0x11u8; 16]);
    let missing_out = ord.run_in_process_with_env(
        &ord.work(),
        ["agent", "policy", "--json"],
        &[
            ("ORD_AGENT_RUN", Some(OsStr::new(&missing_run))),
            ("ORD_AGENT_KEY", Some(OsStr::new("dummy-key"))),
        ],
    );
    assert_eq!(missing_out.status.code(), Some(1));
    let missing_stderr = String::from_utf8_lossy(&missing_out.stderr);
    assert!(
        missing_stderr.contains("\"kind\":\"unknown_run\""),
        "{missing_stderr}"
    );

    // 3. Expired delegation clamps remaining TTL to 0, sets `expired: true`, and denies paths.
    let expired_run = [0x22u8; 16];
    let expired_run_hex = hex::encode(expired_run);
    let repo_cfg_bytes = fs::read(ord.work().join(".ord/config")).unwrap();
    let repo_cfg = pqvcs_cli::repo::Config::parse(&repo_cfg_bytes).unwrap();
    let device = KeyPair::generate(Profile::Default).unwrap();
    let agent = KeyPair::generate(Profile::Default).unwrap();
    let now = SystemClock.now();
    let record = DelegationRecord {
        delegator: device.key_id(),
        agent_public_key: agent.public().clone(),
        workload: b"local:expired-tester".to_vec(),
        agent_run: expired_run.to_vec(),
        scopes: vec![DelegationScope {
            repository: repo_cfg.repository.to_vec(),
            patterns: vec![b"src/**".to_vec()],
            actions: vec![ActionType::Land],
        }],
        not_before: now.saturating_sub(120_000),
        expiry: now.saturating_sub(60_000),
    };
    let signed = SignedRecord::sign(&record, &device, Profile::Default).unwrap();
    let stored = StoredRecord::from_signed(&signed);
    let run_dir = ord.work().join(".ord/runs").join(&expired_run_hex);
    fs::create_dir_all(&run_dir).unwrap();
    fs::write(run_dir.join("delegation"), stored.encode().unwrap()).unwrap();

    let exp_out = ord.run_in_process_with_env(
        &ord.work(),
        ["agent", "policy", "--json", "--check-path", "src/lib.rs"],
        &[
            ("ORD_AGENT_RUN", Some(OsStr::new(&expired_run_hex))),
            ("ORD_AGENT_KEY", Some(OsStr::new("dummy-key"))),
        ],
    );
    assert_eq!(
        exp_out.status.code(),
        Some(0),
        "expired delegation policy failed: {}",
        String::from_utf8_lossy(&exp_out.stderr)
    );
    let exp_json = String::from_utf8_lossy(&exp_out.stdout);
    assert!(exp_json.contains("\"active_run\":true"), "{exp_json}");
    assert!(exp_json.contains("\"expired\":true"), "{exp_json}");
    assert!(exp_json.contains("\"remaining_ttl\":\"0s\""), "{exp_json}");
    assert!(exp_json.contains("\"remaining_ttl_ms\":0"), "{exp_json}");
    assert!(
        exp_json.contains(
            "{\"path\":\"src/lib.rs\",\"allowed\":false,\"reason\":\"delegation_expired\"}"
        ),
        "{exp_json}"
    );
}
