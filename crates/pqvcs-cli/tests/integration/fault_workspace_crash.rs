//! Crash-boundary fault injection tests for native local workspaces
//! (boundaries B1, B2, B3, B4) using `ord-fault` and `ORD_TEST_WORKSPACE_FAULT`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use crate::common::{shared_keys, OrdHarness, TestDir};

const WORKSPACE_FAULT_EXIT: i32 = 99;

fn ord_fault_cmd(ord: &OrdHarness, cwd: impl AsRef<Path>, args: &[&str]) -> Command {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_ord-fault"));
    cmd.current_dir(cwd.as_ref())
        .env("PQVCS_KEY_DIR", ord.key_dir())
        .env("PQVCS_SIGN_KEY_DIR", ord.sign_key_dir())
        .env("ORD_CONFIG_HOME", ord.dir().join("config-home"))
        .env_remove("ORD_AGENT_RUN")
        .env_remove("ORD_AGENT_KEY")
        .args(args);
    cmd
}

fn ok(out: Output) {
    assert!(
        out.status.success(),
        "ord-fault failed (code {:?}):\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn crash_at_boundaries_b1_b2_b3_leaves_no_corruption() {
    for boundary in ["workspace_b1", "workspace_b2", "workspace_b3"] {
        let ord = OrdHarness::sharing_keys(&format!("ws-fault-{boundary}"), shared_keys());
        ok(ord_fault_cmd(&ord, ord.work(), &["init"]).output().unwrap());
        fs::write(ord.work().join("file.txt"), "v1\n").unwrap();
        ok(ord_fault_cmd(&ord, ord.work(), &["save", "-m", "v1"])
            .output()
            .unwrap());

        let ws_parent = TestDir::new(&format!("ws-fault-{boundary}-dir"));
        let ws1 = ws_parent.path().join("ws1");

        let faulted = ord_fault_cmd(
            &ord,
            ord.work(),
            &["workspace", "add", "alpha", ws1.to_str().unwrap()],
        )
        .env("ORD_TEST_WORKSPACE_FAULT", boundary)
        .output()
        .unwrap();

        assert_eq!(
            faulted.status.code(),
            Some(WORKSPACE_FAULT_EXIT),
            "expected fault exit {WORKSPACE_FAULT_EXIT} at {boundary}, got {faulted:?}"
        );

        // Repository must still verify cleanly and doctor must run read-only without panicking.
        ok(ord_fault_cmd(&ord, ord.work(), &["verify"])
            .output()
            .unwrap());
        ok(
            ord_fault_cmd(&ord, ord.work(), &["workspace", "doctor", "--json"])
                .output()
                .unwrap(),
        );
    }
}

#[test]
fn crash_at_boundary_b4_before_oplog_append_leaves_repo_consistent() {
    let ord = OrdHarness::sharing_keys("ws-fault-b4", shared_keys());
    ok(ord_fault_cmd(&ord, ord.work(), &["init"]).output().unwrap());
    fs::write(ord.work().join("file.txt"), "v1\n").unwrap();
    ok(ord_fault_cmd(&ord, ord.work(), &["save", "-m", "v1"])
        .output()
        .unwrap());

    let ws_parent = TestDir::new("ws-fault-b4-dir");
    let ws1 = ws_parent.path().join("ws1");
    ok(ord_fault_cmd(
        &ord,
        ord.work(),
        &["workspace", "add", "alpha", ws1.to_str().unwrap()],
    )
    .output()
    .unwrap());

    // Edit in linked workspace and crash at B4 right before oplog append.
    fs::write(ws1.join("file.txt"), "v2-crashed\n").unwrap();
    let faulted = ord_fault_cmd(&ord, &ws1, &["save", "-m", "v2"])
        .env("ORD_TEST_WORKSPACE_FAULT", "workspace_b4")
        .output()
        .unwrap();
    assert_eq!(
        faulted.status.code(),
        Some(WORKSPACE_FAULT_EXIT),
        "expected fault exit {WORKSPACE_FAULT_EXIT} at workspace_b4, got {faulted:?}"
    );

    // B4 triggers right after `.ord/oplog` append and before local `wc-state`
    // is updated. Because the append is the commit point, the save is durable,
    // `ord verify` passes, `ord log` contains `v2`, and `ord status` + `doctor`
    // recover cleanly without corruption.
    ok(ord_fault_cmd(&ord, ord.work(), &["verify"])
        .output()
        .unwrap());
    let log_out = ord_fault_cmd(&ord, &ws1, &["log"]).output().unwrap();
    ok(log_out.clone());
    assert!(
        String::from_utf8_lossy(&log_out.stdout).contains("v2"),
        "expected durable v2 commit in log after B4 crash"
    );
    ok(ord_fault_cmd(&ord, &ws1, &["status"]).output().unwrap());
    ok(
        ord_fault_cmd(&ord, ord.work(), &["workspace", "doctor", "--json"])
            .output()
            .unwrap(),
    );
    assert_eq!(
        fs::read_to_string(ws1.join("file.txt")).unwrap(),
        "v2-crashed\n"
    );
}
