//! Process output assertion and decoding helpers for `pqvcs-cli` integration tests.

use std::process::Output;

/// Asserts that `output` succeeded for `action` and returns its stdout bytes.
pub fn checked_action(output: Output, action: &str) -> Vec<u8> {
    assert!(
        output.status.success(),
        "{action}: status {:?}\nstdout: {}\nstderr: {}",
        output.status,
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Asserts that `output` succeeded for `action`.
pub fn assert_checked_action(output: &Output, action: &str) {
    assert!(
        output.status.success(),
        "{action}: status {:?}, stderr {}",
        output.status,
        String::from_utf8_lossy(&output.stderr)
    );
}

/// Asserts that `out` exited with code 0 and returns `out`.
pub fn ok_output(out: Output) -> Output {
    assert_eq!(
        out.status.code(),
        Some(0),
        "stderr: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

/// Asserts that `out` exited with code 0 for `command`, reporting stdout and stderr on failure.
pub fn run_ok(out: Output, command: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{command} failed\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

/// Asserts that `out` exited with code 0 for `label`, reporting stdout and
/// stderr on failure.
pub fn assert_ok(out: &Output, label: &str) {
    assert_eq!(
        out.status.code(),
        Some(0),
        "{label} failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr),
    );
}

/// Lossily decodes `out.stdout` into an owned `String`.
pub fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// Lossily decodes `out.stderr` into an owned `String`.
pub fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).into_owned()
}

/// Lossily decodes `bytes` into an owned `String`.
pub fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

/// Decodes UTF-8 `bytes` and trims leading and trailing whitespace.
pub fn trimmed_text(bytes: &[u8]) -> String {
    std::str::from_utf8(bytes).unwrap().trim().to_owned()
}
