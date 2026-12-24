//! Integration tests for delegated agent path-scope enforcement across
//! colocated Git branch imports and writing CLI pre-snapshots.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::Command;

use pqvcs_kernel::record::op_type;

use crate::backend_agent::{
    indexed_ops, init_repository, operation_records, ord_with_private_key_dir,
};
use pqvcs_cli_test_support::common::{binary, OrdHarness};

fn scoped_agent_command(
    ord: &OrdHarness,
    mode: &str,
    scopes: &[&str],
    deny_paths: &[&str],
) -> Command {
    let test_exe = std::env::current_exe().unwrap();
    let mut cmd = ord.command(["agent", "--name", "scoped-tester", "--hours", "1"]);
    for scope in scopes {
        cmd.args(["--scope", scope]);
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
        other => panic!("unknown child mode {other}"),
    }
}

fn scope_colocated_git_branch_child(work: &Path) {
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .args(args)
            .current_dir(work)
            .output()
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
        let out = Command::new(binary())
            .args(&args)
            .current_dir(work)
            .output()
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
++++ b/src/main.rs
@@ -1 +1 @@
-fn main() {}
+fn main() { println!(\"hi\"); }
";
    let mut apply_child = Command::new(binary())
        .args(["apply", "--yes"])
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

    let init = ord.run(["init"]);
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

    let list = ord.run(["agent", "list"]);
    assert_eq!(list.status.code(), Some(0));
    let list_stdout = String::from_utf8_lossy(&list.stdout);
    assert!(list_stdout.contains("ended"), "{list_stdout}");
    assert!(!list_stdout.contains("dead"), "{list_stdout}");

    let verify = ord.run(["verify"]);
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
    let baseline = ord.run(["save", "-m", "baseline"]);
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

    let verify = ord.run(["verify"]);
    assert_eq!(
        verify.status.code(),
        Some(0),
        "verify failed: {}",
        String::from_utf8_lossy(&verify.stderr)
    );
}
