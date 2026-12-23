//! Test-only Git shim used by [`GitProbe`] in `pqvcs-cli` integration tests.
//!
//! Cargo builds this once with the test binary. At runtime the shim logs each
//! Git verb to `TEST_GIT_STARTS`, applies any `TEST_GIT_MODE` behavior
//! (`old`, `env`, `unsafe`, `fail`, `pause`), and otherwise forwards to
//! `TEST_REAL_GIT`.

use std::env;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::Write;
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::Duration;

const KNOWN_VERBS: &[&str] = &[
    "version",
    "config",
    "rev-parse",
    "rev-list",
    "update-ref",
    "write-tree",
    "cat-file",
    "read-tree",
    "update-index",
    "ls-files",
];

fn env_value(name: &str) -> OsString {
    env::var_os(name).unwrap_or_default()
}

fn append_trace(line: &str) {
    let path = env_value("TEST_GIT_STARTS");
    if path.is_empty() {
        return;
    }
    let Ok(mut file) = OpenOptions::new().create(true).append(true).open(path) else {
        return;
    };
    let _ = writeln!(file, "{line}");
}

fn detect_verb(args: &[OsString]) -> &'static str {
    for arg in args {
        if let Some(text) = arg.to_str() {
            if let Some(&verb) = KNOWN_VERBS.iter().find(|&&known| known == text) {
                return verb;
            }
        }
    }
    "other"
}

fn run_real_git(args: &[OsString]) -> i32 {
    let status = Command::new(env_value("TEST_REAL_GIT"))
        .args(args)
        .stdin(Stdio::inherit())
        .stdout(Stdio::inherit())
        .stderr(Stdio::inherit())
        .status();
    match status {
        Ok(status) => status.code().unwrap_or(1),
        Err(error) => {
            eprintln!("probe Git shim failed to start Git: {error}");
            1
        }
    }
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
    eprintln!("probe Git shim failed to start Git: {error}");
    1
}

#[cfg(not(unix))]
fn forward(args: &[OsString]) -> i32 {
    run_real_git(args)
}

fn run_pause(args: &[OsString]) -> i32 {
    let ready = env_value("TEST_GIT_READY");
    if !ready.is_empty() {
        let _ = File::create(&ready);
    }
    let release = env_value("TEST_GIT_RELEASE");
    let release_path = Path::new(&release);
    let mut attempts = 0usize;
    while !release_path.is_file() {
        if attempts >= 400 {
            return 44;
        }
        attempts += 1;
        thread::sleep(Duration::from_millis(50));
    }
    let code = run_real_git(args);
    let mut done = release;
    done.push(".done");
    let _ = File::create(&done);
    code
}

fn main() {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    let verb = detect_verb(&args);
    append_trace(verb);

    let mode = env::var("TEST_GIT_MODE").unwrap_or_default();
    match mode.as_str() {
        "old" => {
            println!("git version 2.33.0");
            return;
        }
        "env" => {
            if ["GIT_DIR", "GIT_INDEX_FILE", "ORD_AGENT_KEY"]
                .iter()
                .any(|name| env::var_os(name).is_some())
            {
                append_trace("caller environment leaked to Git");
                std::process::exit(43);
            }
        }
        "unsafe"
            if verb == "rev-parse"
                && args.first().and_then(|arg| arg.to_str()) == Some("rev-parse") =>
        {
            eprintln!("fatal: detected dubious ownership");
            std::process::exit(128);
        }
        "fail" if verb == "update-ref" => {
            eprintln!("test ref transaction failed");
            std::process::exit(42);
        }
        "pause" if verb == "update-ref" => {
            std::process::exit(run_pause(&args));
        }
        _ => {}
    }

    std::process::exit(forward(&args));
}
