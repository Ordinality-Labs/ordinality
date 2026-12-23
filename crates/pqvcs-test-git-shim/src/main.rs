//! Test-only Git shim used by the drift property.
//!
//! Cargo builds this once with the test binary. At runtime the shim forwards
//! to real Git, except that the first `update-ref` invocation injects the
//! Git-side interference described by its `TEST_*` environment.

#![cfg_attr(not(test), deny(clippy::wildcard_imports))]
use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::OpenOptions;
use std::io::Write;
use std::process::{Command, Stdio};

fn env_value(name: &str) -> OsString {
    env::var_os(name).unwrap_or_default()
}

fn os(text: &str) -> OsString {
    OsString::from(text)
}

fn global_arg(flag: &str, value: OsString) -> OsString {
    let mut out = os(flag);
    out.push(value);
    out
}

fn append_trace(line: &str) {
    let path = env_value("TEST_TRACE");
    if path.is_empty() {
        return;
    }
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) else {
        return;
    };
    let _ = writeln!(file, "{line}");
}

fn run_git(args: &[OsString]) {
    let mut command = Command::new(env_value("TEST_REAL_GIT"));
    command
        .arg(global_arg("--git-dir=", env_value("TEST_GIT_DIR")))
        .arg(global_arg("--work-tree=", env_value("TEST_WORK_TREE")))
        .args(args)
        .stdin(Stdio::null());
    let _ = command.status();
}

fn update_args(reference: &str, value: OsString) -> Vec<OsString> {
    vec![os("update-ref"), os(reference), value]
}

fn delete_args(reference: &str) -> Vec<OsString> {
    vec![os("update-ref"), os("-d"), os(reference)]
}

fn inject_ref(action: &str, commit: &str, reference: &str) {
    let action = env::var(action).unwrap_or_default();
    let args = match action.as_str() {
        "injected" => update_args(reference, env_value(commit)),
        "parked" => update_args(reference, env_value("TEST_PARKED")),
        "delete" => delete_args(reference),
        _ => return,
    };
    run_git(&args);
}

fn inject_head() {
    let action = env::var("TEST_INJECT_HEAD").unwrap_or_default();
    let value = match action.as_str() {
        "detach-injected" => Some(env_value("TEST_INJECT_HEAD_COMMIT")),
        "detach-parked" => Some(env_value("TEST_PARKED")),
        "detach-base" => Some(env_value("TEST_BASE")),
        _ => None,
    };
    if let Some(value) = value {
        run_git(&[os("update-ref"), os("--no-deref"), os("HEAD"), value]);
        return;
    }
    if action == "attach-topic" {
        run_git(&[os("symbolic-ref"), os("HEAD"), os("refs/heads/topic")]);
    }
}

fn inject_once() {
    let done = env_value("TEST_DONE");
    if done.is_empty() {
        return;
    }
    if OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&done)
        .is_err()
    {
        return;
    }
    append_trace("injected");
    inject_ref(
        "TEST_INJECT_MAIN",
        "TEST_INJECT_MAIN_COMMIT",
        "refs/heads/main",
    );
    inject_ref(
        "TEST_INJECT_TOPIC",
        "TEST_INJECT_TOPIC_COMMIT",
        "refs/heads/topic",
    );
    inject_ref(
        "TEST_INJECT_PARKED",
        "TEST_INJECT_PARKED_COMMIT",
        "refs/ord/parked/main/1",
    );
    inject_ref(
        "TEST_INJECT_UNMANAGED",
        "TEST_INJECT_UNMANAGED_COMMIT",
        "refs/ord/other",
    );
    inject_head();
    append_trace("done");
}

#[cfg(unix)]
fn forward(args: &[OsString]) -> i32 {
    use std::os::unix::process::CommandExt;

    let error = Command::new(env_value("TEST_REAL_GIT"))
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .exec();
    eprintln!("race Git shim failed to start Git: {error}");
    1
}

#[cfg(not(unix))]
fn forward(args: &[OsString]) -> i32 {
    let status = Command::new(env_value("TEST_REAL_GIT"))
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            eprintln!("race Git shim failed to start Git: {error}");
            1
        }
    }
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    if args.iter().any(|arg| arg == OsStr::new("update-ref")) {
        inject_once();
    }
    std::process::exit(forward(&args));
}
