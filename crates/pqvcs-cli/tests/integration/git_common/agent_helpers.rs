//! Shared helper builders for running Git-bridge integration tests inside the
//! default OS sandboxed `ord agent` environment.

use std::ffi::OsString;

pub(crate) fn agent_git_allow_env(extra: &[&str]) -> Vec<String> {
    [
        "HOME",
        "XDG_CONFIG_HOME",
        "USERPROFILE",
        "GIT_CONFIG_NOSYSTEM",
        "GIT_ATTR_NOSYSTEM",
        "GIT_AUTHOR_NAME",
        "GIT_AUTHOR_EMAIL",
        "GIT_COMMITTER_NAME",
        "GIT_COMMITTER_EMAIL",
        "CARGO_BIN_EXE_ord",
        "NEXTEST_BIN_EXE_ord",
        "ORD_TEST_NO_FSYNC",
    ]
    .into_iter()
    .chain(extra.iter().copied())
    .map(str::to_owned)
    .collect()
}

pub(crate) fn agent_git_prefix_args(name: &str, extra_envs: &[&str]) -> Vec<OsString> {
    let mut args = vec![
        OsString::from("agent"),
        OsString::from("--name"),
        OsString::from(name),
        OsString::from("--hours"),
        OsString::from("1"),
    ];
    // Git for Windows's `sanitize_stdfds()` unconditionally opens `NUL`
    // (`\Device\Null`) read-write on startup, which Windows AppContainer
    // denies with `ERROR_ACCESS_DENIED`. Linux and macOS still run these
    // Git-import integration tests inside their OS sandboxes, while Windows
    // AppContainer isolation is covered by `pqvcs-cli-agent`'s native tests.
    #[cfg(windows)]
    args.push(OsString::from("--sandbox=off"));
    for var in agent_git_allow_env(extra_envs) {
        args.push(OsString::from(format!("--allow-env={var}")));
    }
    args.push(OsString::from("--"));
    args
}

pub(crate) fn agent_git_in_process_args(
    name: &str,
    command: Vec<OsString>,
    extra_envs: &[&str],
) -> pqvcs_cli::commands::agent::AgentArgs {
    let mut args = pqvcs_cli::commands::agent::AgentArgs::for_command(command);
    args.name = Some(name.to_owned());
    args.hours = Some(1);
    #[cfg(windows)]
    args.disable_sandbox();
    args.allow_env = agent_git_allow_env(extra_envs);
    args
}

pub(crate) fn agent_git_helper_command(
    ord: &pqvcs_cli_test_support::OrdHarness,
    name: &str,
    helper: &str,
    extra_envs: &[&str],
) -> std::process::Command {
    let mut command = pqvcs_cli_test_support::git::ord_command(ord, &[]);
    command
        .args(agent_git_prefix_args(name, extra_envs))
        .arg(std::env::current_exe().unwrap())
        .args([helper, "--exact", "--ignored", "--nocapture"]);
    command
}

#[test]
fn agent_git_allow_env_forwards_test_no_fsync() {
    let allow = agent_git_allow_env(&[]);
    assert!(
        allow.iter().any(|var| var == "ORD_TEST_NO_FSYNC"),
        "agent_git_allow_env must include ORD_TEST_NO_FSYNC: {allow:?}"
    );
}
