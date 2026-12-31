//! Shared sandbox allowlist CLI argument helpers for `backend_agent*` tests.

use std::ffi::OsString;
use std::path::Path;
use std::process::Command;

use pqvcs_cli_test_support::OrdHarness;

const CHILD_HELPER_ENVS: &[&str] = &[
    "ORD_AGENT_CHILD_MODE",
    "ORD_AGENT_CHILD_WORK",
    "ORD_AGENT_CHILD_SCAN",
    "ORD_AGENT_CHILD_EXIT",
    "ORD_AGENT_CHILD_WRITE",
    "ORD_AGENT_CHILD_RELEASE",
    "ORD_TEST_FAULT",
    "ORD_TEST_FAULT_DIR",
    "CARGO_BIN_EXE_ord",
    "NEXTEST_BIN_EXE_ord",
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "ORD_AGENT_READY_FILE",
];

pub(crate) fn push_child_sandbox_args(
    args: &mut Vec<OsString>,
    ord_dir: &Path,
    sandbox: Option<&str>,
) {
    if let Some(sb) = sandbox {
        args.push(OsString::from("--sandbox"));
        args.push(OsString::from(sb));
    }
    for env_name in CHILD_HELPER_ENVS {
        args.push(OsString::from("--allow-env"));
        args.push(OsString::from(env_name));
    }
    args.push(OsString::from("--allow-write"));
    args.push(ord_dir.as_os_str().to_os_string());
}

pub(crate) fn watch_agent_command(ord: &OrdHarness) -> Command {
    ord.command([
        "agent",
        "--allow-env=ORD_WATCH_TEST_MODE",
        "--allow-env=ORD_WATCH_TEST_WORK",
        "--allow-env=ORD_WATCH_READY_FILE",
        "--allow-env=ORD_WATCH_STOP_FILE",
    ])
}

pub(crate) fn remote_agent_prefix<'a>(tools_dir: &'a str, ord_bin: &'a str) -> Vec<&'a str> {
    vec![
        "agent",
        "--allow-env=ORD_GH",
        "--allow-env=ORD_GIT",
        "--allow-write",
        tools_dir,
        "--",
        ord_bin,
    ]
}

pub(crate) fn remote_push_cmd(ord: &OrdHarness, remote_dir: &Path, ord_bin: &Path) -> Command {
    let mut cmd = ord.command([
        "agent",
        "--allow-write",
        remote_dir.to_str().unwrap(),
        "--",
        ord_bin.to_str().unwrap(),
        "git",
        "push",
    ]);
    cmd.env("ORD_NON_INTERACTIVE", "1");
    cmd
}

pub(crate) fn remote_merge_cmd(
    ord: &OrdHarness,
    tools_dir: &Path,
    gh: &Path,
    ord_bin: &Path,
) -> Command {
    let mut cmd = ord.command([
        "agent",
        "--allow-env=ORD_GH",
        "--allow-write",
        tools_dir.to_str().unwrap(),
        "--",
        ord_bin.to_str().unwrap(),
        "pr",
        "merge",
        "42",
        "--forge",
        "github",
        "--repo",
        "acme/widgets",
    ]);
    cmd.env("ORD_GH", gh).env("ORD_NON_INTERACTIVE", "1");
    cmd
}

pub(crate) fn agent_helper_cmd(ord: &OrdHarness, mode: &str, sandbox: Option<&str>) -> Command {
    let helper = std::env::current_exe().unwrap();
    let mut args: Vec<OsString> = ["agent", "--name", "tester", "--hours", "1"]
        .into_iter()
        .map(OsString::from)
        .collect();
    push_child_sandbox_args(&mut args, ord.dir(), sandbox);
    args.push(OsString::from("--"));
    args.push(helper.into_os_string());
    for arg in [
        "backend_agent::child_helper",
        "--exact",
        "--ignored",
        "--nocapture",
    ] {
        args.push(OsString::from(arg));
    }
    let mut command = ord.command(args);
    command
        .env("ORD_AGENT_CHILD_MODE", mode)
        .env("ORD_AGENT_CHILD_WORK", ord.work())
        .env("ORD_AGENT_CHILD_SCAN", ord.dir());
    command
}
