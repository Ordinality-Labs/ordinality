//! Test-only Git shim used by the drift property.
//!
//! Cargo builds this once with the test binary. At runtime the shim forwards
//! to real Git, except that the first `update-ref` invocation injects the
//! Git-side interference described by its `TEST_*` environment.

use std::env;
use std::ffi::{OsStr, OsString};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn env_value(name: &str) -> OsString {
    env::var_os(name).unwrap_or_default()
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

fn git_dir() -> Option<PathBuf> {
    let dir = env_value("TEST_GIT_DIR");
    (!dir.is_empty()).then(|| PathBuf::from(dir))
}

fn loose_ref_path(git_dir: &Path, reference: &str) -> PathBuf {
    let mut path = git_dir.to_path_buf();
    for part in reference.split('/') {
        if !part.is_empty() {
            path.push(part);
        }
    }
    path
}

fn write_ref_file(path: &Path, content: &str) {
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let _ = fs::write(path, content);
}

fn write_loose_ref(git_dir: &Path, reference: &str, oid: &str) {
    let oid = oid.trim();
    if oid.is_empty() {
        return;
    }
    let path = loose_ref_path(git_dir, reference);
    write_ref_file(&path, &format!("{oid}\n"));
}

fn remove_from_packed_refs(git_dir: &Path, reference: &str) {
    let packed_path = git_dir.join("packed-refs");
    let Ok(contents) = fs::read_to_string(&packed_path) else {
        return;
    };
    let mut out = String::with_capacity(contents.len());
    let mut removed = false;
    let mut skip_peeled = false;
    for line in contents.lines() {
        if skip_peeled {
            skip_peeled = false;
            if line.starts_with('^') {
                continue;
            }
        }
        let is_target = !line.starts_with('#')
            && !line.starts_with('^')
            && line
                .split_once(' ')
                .is_some_and(|(_, name)| name.trim() == reference);
        if is_target {
            removed = true;
            skip_peeled = true;
            continue;
        }
        out.push_str(line);
        out.push('\n');
    }
    if removed {
        let _ = fs::write(&packed_path, out);
    }
}

fn delete_ref(git_dir: &Path, reference: &str) {
    let path = loose_ref_path(git_dir, reference);
    match fs::remove_file(&path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => {}
    }
    remove_from_packed_refs(git_dir, reference);
}

fn inject_ref(git_dir: &Path, action: &str, commit: &str, reference: &str) {
    let action = env::var(action).unwrap_or_default();
    match action.as_str() {
        "injected" => {
            if let Ok(oid) = env::var(commit) {
                write_loose_ref(git_dir, reference, &oid);
            }
        }
        "parked" => {
            if let Ok(oid) = env::var("TEST_PARKED") {
                write_loose_ref(git_dir, reference, &oid);
            }
        }
        "delete" => delete_ref(git_dir, reference),
        _ => {}
    }
}

fn inject_head(git_dir: &Path) {
    let action = env::var("TEST_INJECT_HEAD").unwrap_or_default();
    let value = match action.as_str() {
        "detach-injected" => env::var("TEST_INJECT_HEAD_COMMIT").ok(),
        "detach-parked" => env::var("TEST_PARKED").ok(),
        "detach-base" => env::var("TEST_BASE").ok(),
        _ => None,
    };
    if let Some(value) = value {
        let oid = value.trim();
        if !oid.is_empty() {
            write_ref_file(&git_dir.join("HEAD"), &format!("{oid}\n"));
        }
        return;
    }
    if action == "attach-topic" {
        write_ref_file(&git_dir.join("HEAD"), "ref: refs/heads/topic\n");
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
    let Some(git_dir) = git_dir() else {
        return;
    };
    append_trace("injected");
    inject_ref(
        &git_dir,
        "TEST_INJECT_MAIN",
        "TEST_INJECT_MAIN_COMMIT",
        "refs/heads/main",
    );
    inject_ref(
        &git_dir,
        "TEST_INJECT_TOPIC",
        "TEST_INJECT_TOPIC_COMMIT",
        "refs/heads/topic",
    );
    inject_ref(
        &git_dir,
        "TEST_INJECT_PARKED",
        "TEST_INJECT_PARKED_COMMIT",
        "refs/ord/parked/main/1",
    );
    inject_ref(
        &git_dir,
        "TEST_INJECT_UNMANAGED",
        "TEST_INJECT_UNMANAGED_COMMIT",
        "refs/ord/other",
    );
    inject_head(&git_dir);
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
