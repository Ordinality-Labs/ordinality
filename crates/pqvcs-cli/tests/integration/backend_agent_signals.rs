//! Subprocess Unix signal-handling tests for `ord agent` (`SIGINT`, `SIGTERM`,
//! and double-interrupt teardown).
//!
//! Kept in a dedicated allowlisted module because real POSIX signal delivery
//! and process-group forwarding require a real `ord` subprocess.

use crate::in_process_runner::OrdHarnessInProcessExt;
use std::fs;
use std::os::unix::process::CommandExt;
use std::process::Stdio;
use std::time::{Duration, Instant};

use pqvcs_kernel::record::op_type;

use crate::backend_agent::{indexed_ops, init_repository, ord_with_private_key_dir};
use crate::unix_signal;

const SIGNAL_EDIT_AND_WAIT_SCRIPT: &str =
    "printf 'from agent\\n' > agent-work.txt; printf 'ready\\n' > \"$ORD_AGENT_READY_FILE\"; exec sleep 30";

#[test]
fn agent_sigint_records_run_end_and_preserves_subsequent_human_edit() {
    let ord = ord_with_private_key_dir("agent-sigint-teardown");
    init_repository(&ord);
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    let baseline = ord.run_in_process(["save", "-m", "baseline"]);
    assert_eq!(baseline.status.code(), Some(0));

    let ready_file = ord.dir().join("ready");
    let mut command = ord.command([
        "agent",
        "--name",
        "tester",
        "--hours",
        "1",
        "--allow-env=ORD_AGENT_READY_FILE",
        "--allow-write",
        ord.dir().to_str().unwrap(),
        "--",
        "sh",
        "-c",
        SIGNAL_EDIT_AND_WAIT_SCRIPT,
    ]);
    command
        .env("ORD_AGENT_READY_FILE", &ready_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command.spawn().unwrap();
    let pid = child.id();

    unix_signal::wait_for_file(&ready_file, &mut child, "ready");
    unix_signal::wait_for_signal_guard(pid, &mut child);

    // Send SIGINT to the process group, matching interactive terminal Ctrl-C.
    unix_signal::send_signal_to_group(pid, libc::SIGINT)
        .expect("send SIGINT to agent process group");

    let out = child.wait_with_output().unwrap();
    assert_ne!(
        out.status.code(),
        Some(0),
        "interrupted agent should exit non-zero"
    );

    let ops = indexed_ops(&ord.work());
    let types: Vec<u64> = ops.iter().map(|op| op.op_type).collect();
    assert!(types.contains(&op_type::RUN_START), "{types:?}");
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");
    assert!(!types.contains(&op_type::RUN_CLOSED), "{types:?}");

    let run_hex = ops
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .and_then(|op| op.run.as_deref())
        .map(hex::encode)
        .expect("RUN_START must have run id");

    // Make a subsequent human edit and save it.
    fs::write(ord.work().join("human.txt"), b"human edit\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "human work"]);
    assert_eq!(
        save.status.code(),
        Some(0),
        "human save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    // Undo the agent run: agent-work.txt is reverted, human.txt is preserved.
    let undo = ord.run_in_process(["undo", "--run", &run_hex[..8], "--yes"]);
    assert_eq!(
        undo.status.code(),
        Some(0),
        "undo --run failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    assert!(!ord.work().join("agent-work.txt").exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("human.txt")).unwrap(),
        "human edit\n"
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
fn agent_sigterm_forwards_to_child_records_run_end_and_preserves_human_edit() {
    let ord = ord_with_private_key_dir("agent-sigterm-teardown");
    init_repository(&ord);
    fs::write(ord.work().join("base.txt"), b"base\n").unwrap();
    let baseline = ord.run_in_process(["save", "-m", "baseline"]);
    assert_eq!(baseline.status.code(), Some(0));

    let ready_file = ord.dir().join("ready");
    let mut command = ord.command([
        "agent",
        "--name",
        "tester",
        "--hours",
        "1",
        "--allow-env=ORD_AGENT_READY_FILE",
        "--allow-write",
        ord.dir().to_str().unwrap(),
        "--",
        "sh",
        "-c",
        SIGNAL_EDIT_AND_WAIT_SCRIPT,
    ]);
    command
        .env("ORD_AGENT_READY_FILE", &ready_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let pid = child.id();

    unix_signal::wait_for_file(&ready_file, &mut child, "ready");
    unix_signal::wait_for_signal_guard(pid, &mut child);

    // Send SIGTERM directly to ord's PID (not the process group) to verify
    // forwarding to the child.
    unix_signal::send_signal(pid, libc::SIGTERM).expect("send SIGTERM to agent pid");

    let out = child.wait_with_output().unwrap();
    assert_ne!(
        out.status.code(),
        Some(0),
        "terminated agent should exit non-zero"
    );

    let ops = indexed_ops(&ord.work());
    let types: Vec<u64> = ops.iter().map(|op| op.op_type).collect();
    assert!(types.contains(&op_type::RUN_START), "{types:?}");
    assert_eq!(types.last(), Some(&op_type::RUN_END), "{types:?}");
    assert!(!types.contains(&op_type::RUN_CLOSED), "{types:?}");

    let run_hex = ops
        .iter()
        .find(|op| op.op_type == op_type::RUN_START)
        .and_then(|op| op.run.as_deref())
        .map(hex::encode)
        .expect("RUN_START must have run id");

    fs::write(ord.work().join("human.txt"), b"human after sigterm\n").unwrap();
    let save = ord.run_in_process(["save", "-m", "human work"]);
    assert_eq!(
        save.status.code(),
        Some(0),
        "human save failed: {}",
        String::from_utf8_lossy(&save.stderr)
    );

    let undo = ord.run_in_process(["undo", "--run", &run_hex[..8], "--yes"]);
    assert_eq!(
        undo.status.code(),
        Some(0),
        "undo --run failed: {}",
        String::from_utf8_lossy(&undo.stderr)
    );
    assert!(!ord.work().join("agent-work.txt").exists());
    assert_eq!(
        fs::read_to_string(ord.work().join("human.txt")).unwrap(),
        "human after sigterm\n"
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
fn agent_second_interrupt_exits_promptly_when_child_ignores_first() {
    let ord = ord_with_private_key_dir("agent-second-signal");
    init_repository(&ord);

    let ready_file = ord.dir().join("ready");
    let caught_file = ord.dir().join("caught");
    let mut command = ord.command([
        "agent",
        "--name",
        "hung-child", "--hours", "1",
        "--allow-env=ORD_AGENT_READY_FILE", "--allow-env=ORD_AGENT_CAUGHT_FILE",
        "--allow-write", ord.dir().to_str().unwrap(), "--",
        "sh",
        "-c",
        "trap 'printf caught > \"$ORD_AGENT_CAUGHT_FILE\"' TERM; printf ready > \"$ORD_AGENT_READY_FILE\"; while :; do sleep 30 & wait $!; done",
    ]);
    command
        .env("ORD_AGENT_READY_FILE", &ready_file)
        .env("ORD_AGENT_CAUGHT_FILE", &caught_file)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .process_group(0);
    let mut child = command.spawn().unwrap();
    let pid = child.id();

    unix_signal::wait_for_file(&ready_file, &mut child, "ready");
    unix_signal::wait_for_signal_guard(pid, &mut child);

    // First SIGTERM is caught by ord and forwarded to sh (which traps it and stays alive).
    unix_signal::send_signal(pid, libc::SIGTERM).expect("send first SIGTERM to agent pid");
    unix_signal::wait_for_file(&caught_file, &mut child, "caught");
    assert!(
        child.try_wait().unwrap().is_none(),
        "ord agent should still be waiting on the child after the first SIGTERM"
    );

    // Second SIGTERM restores default handling and exits ord promptly.
    let start = Instant::now();
    unix_signal::send_signal(pid, libc::SIGTERM).expect("send second SIGTERM to agent pid");

    let deadline = Instant::now() + Duration::from_secs(5);
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        assert!(
            Instant::now() < deadline,
            "ord agent did not exit promptly after second SIGTERM"
        );
        std::thread::sleep(unix_signal::POLL);
    };
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "second signal took too long: {:?}",
        start.elapsed()
    );
    assert!(!status.success());

    // Clean up the backgrounded sleep child process group.
    let _ = unix_signal::send_signal_to_group(pid, libc::SIGKILL);
}
