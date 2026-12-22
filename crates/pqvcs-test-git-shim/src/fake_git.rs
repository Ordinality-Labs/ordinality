//! Test-only Git shim used by the arbitrary-Git-data no-panic property.
//!
//! Cargo builds this once with the test binary. At runtime the shim replies
//! to selected Git subcommands with payload bytes from `FAKE_GIT_*` files so
//! `prop_git_no_panic` can feed arbitrary or malformed Git output into `ord`.

use std::io::{BufRead, Write};

fn payload(name: &str) {
    let Ok(path) = std::env::var(name) else {
        return;
    };
    let Ok(bytes) = std::fs::read(path) else {
        return;
    };
    let mut out = std::io::stdout().lock();
    let _ = out.write_all(&bytes);
    let _ = out.flush();
}

fn main() {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    if args.iter().any(|arg| arg == "version") {
        println!("git version 2.50.1");
        return;
    }
    if args.iter().any(|arg| arg == "cat-file") {
        let mut line = String::new();
        let _ = std::io::stdin().lock().read_line(&mut line);
        payload("FAKE_GIT_CAT_FILE_OUTPUT");
        return;
    }
    if args.iter().any(|arg| arg == "config") {
        payload("FAKE_GIT_CONFIG_OUTPUT");
        return;
    }
    if args.iter().any(|arg| arg == "for-each-ref") {
        payload("FAKE_GIT_FOR_EACH_REF_OUTPUT");
        return;
    }
    if args.iter().any(|arg| arg == "symbolic-ref") {
        payload("FAKE_GIT_SYMBOLIC_REF_OUTPUT");
        return;
    }
    if args.iter().any(|arg| arg == "rev-parse") {
        println!(".git");
        return;
    }
    std::process::exit(1);
}
