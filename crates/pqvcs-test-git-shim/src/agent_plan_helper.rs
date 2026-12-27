//! Test-only helper binary used by `prop_git_agent` in `pqvcs-cli` integration
//! tests.
//!
//! Cargo builds this once alongside the test binary. For agent property cases
//! that only edit files and create Git commits (no `ord status` step), `ord
//! agent` spawns this small binary instead of re-invoking the full integration
//! test executable.

use std::env;
use std::ffi::OsString;
use std::fs;
use std::path::Path;
use std::process::Command;

fn decode_nibble(byte: u8) -> u8 {
    match byte {
        b'0'..=b'9' => byte - b'0',
        b'a'..=b'f' => byte - b'a' + 10,
        b'A'..=b'F' => byte - b'A' + 10,
        other => panic!("invalid hex byte {other:#04x}"),
    }
}

fn decode_hex(text: &str) -> Vec<u8> {
    let (pairs, remainder) = text.as_bytes().as_chunks::<2>();
    assert!(remainder.is_empty(), "odd-length hex string");
    let mut out = Vec::with_capacity(pairs.len());
    for pair in pairs {
        out.push((decode_nibble(pair[0]) << 4) | decode_nibble(pair[1]));
    }
    out
}

fn decode_text(text: &str) -> String {
    String::from_utf8(decode_hex(text)).expect("plan field must be valid UTF-8")
}

fn write_work_path(work: &Path, path: &str, bytes: &[u8]) {
    let path = work.join(path);
    fs::create_dir_all(path.parent().expect("work file parent")).expect("create parent dirs");
    fs::write(path, bytes).expect("write work file");
}

fn remove_work_path(work: &Path, path: &str) {
    let path = work.join(path);
    fs::remove_file(&path).expect("remove work file");
    for parent in path.ancestors().skip(1) {
        if parent == work {
            break;
        }
        if fs::remove_dir(parent).is_err() {
            break;
        }
    }
}

fn run_git(git: &OsString, work: &Path, args: &[&str]) {
    let output = Command::new(git)
        .current_dir(work)
        .args(args)
        .output()
        .unwrap_or_else(|error| panic!("failed to run git {args:?}: {error}"));
    if !output.status.success() {
        eprintln!(
            "git {args:?} failed ({:?})\nstdout: {}\nstderr: {}",
            output.status,
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr),
        );
        std::process::exit(output.status.code().unwrap_or(1));
    }
}

fn main() {
    let Some(plan) = env::var_os("ORD_PROP14_PLAN") else {
        return;
    };
    let git = env::var_os("ORD_PROP14_GIT").unwrap_or_else(|| OsString::from("git"));
    let work = env::current_dir().expect("current directory");
    let contents = fs::read_to_string(&plan).expect("read ORD_PROP14_PLAN");
    for (line_number, line) in contents.lines().enumerate() {
        if line.is_empty() {
            continue;
        }
        let mut fields = line.split(' ');
        let Some(kind) = fields.next() else {
            continue;
        };
        match kind {
            "W" => {
                let path = decode_text(fields.next().expect("W path"));
                let bytes = decode_hex(fields.next().expect("W bytes"));
                write_work_path(&work, &path, &bytes);
            }
            "R" => {
                let path = decode_text(fields.next().expect("R path"));
                remove_work_path(&work, &path);
            }
            "A" | "C" => {
                let message = decode_text(fields.next().expect("commit message"));
                if kind == "A" {
                    run_git(&git, &work, &["add", "-A", "--", "."]);
                    run_git(&git, &work, &["commit", "--quiet", "-m", message.as_str()]);
                } else {
                    run_git(
                        &git,
                        &work,
                        &["commit", "-a", "--quiet", "-m", message.as_str()],
                    );
                }
            }
            other => {
                eprintln!(
                    "agent_plan_helper: unsupported plan step {other} at line {}",
                    line_number + 1
                );
                std::process::exit(1);
            }
        }
    }
}
