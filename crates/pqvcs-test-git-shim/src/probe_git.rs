//! Test-only Git shim used by [`GitProbe`] in `pqvcs-cli` integration tests.
//!
//! Cargo builds this once with the test binary. At runtime the shim logs each
//! Git verb to `TEST_GIT_STARTS`, applies any `TEST_GIT_MODE` behavior
//! (`old`, `env`, `unsafe`, `fail`, `pause`), and otherwise forwards to
//! `TEST_REAL_GIT`.

use std::env;
use std::ffi::OsString;
use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::net::{SocketAddrV4, TcpStream};
use std::path::Path;
use std::process::{Command, Stdio};
use std::thread;
use std::time::{Duration, Instant};

const PAUSE_TIMEOUT: Duration = Duration::from_secs(20);
const PAUSE_POLL: Duration = Duration::from_millis(2);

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
    "fetch",
    "push",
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
        if let Some(text) = arg.to_str()
            && let Some(&verb) = KNOWN_VERBS.iter().find(|&&known| known == text)
        {
            return verb;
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
    let deadline = Instant::now() + PAUSE_TIMEOUT;
    while !release_path.is_file() {
        if Instant::now() >= deadline {
            return 44;
        }
        thread::sleep(PAUSE_POLL);
    }
    let code = run_real_git(args);
    let mut done = release;
    done.push(".done");
    let _ = File::create(&done);
    code
}

fn run_loopback_pause(args: &[OsString]) -> io::Result<i32> {
    let addr = env::var("TEST_GIT_PAUSE_ADDR")
        .ok()
        .and_then(|value| value.parse::<SocketAddrV4>().ok())
        .filter(|addr| addr.ip().is_loopback())
        .ok_or_else(|| io::Error::other("missing or invalid Git probe loopback address"))?;
    let mut stream = TcpStream::connect_timeout(&addr.into(), PAUSE_TIMEOUT)?;
    stream.set_read_timeout(Some(PAUSE_TIMEOUT))?;
    stream.set_write_timeout(Some(PAUSE_TIMEOUT))?;
    stream.write_all(b"R")?;
    let mut release = [0];
    stream.read_exact(&mut release)?;
    if release != *b"G" {
        return Err(io::Error::other("invalid Git probe release"));
    }
    let code = run_real_git(args);
    stream.write_all(b"D")?;
    Ok(code)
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
        "pause" if matches!(verb, "update-ref" | "fetch" | "push") => {
            std::process::exit(run_pause(&args));
        }
        "pause-update-ref-loopback" if verb == "update-ref" => {
            let code = run_loopback_pause(&args).unwrap_or_else(|error| {
                eprintln!("Git probe pause failed: {error}");
                44
            });
            std::process::exit(code);
        }
        _ => {}
    }

    std::process::exit(forward(&args));
}
