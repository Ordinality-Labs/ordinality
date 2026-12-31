#[cfg(unix)]
#[test]
fn formats_multiline_sanitized_and_bounded_forge_stderr() {
    use std::os::unix::process::ExitStatusExt;

    use super::format_forge_command_failure;
    use super::validate::MAX_FORGE_STDERR_BYTES;

    let status = std::process::ExitStatus::from_raw(4 << 8);
    let stderr = b"line one: \x1b[31mfailed\x1b[0m\n  \nline two: \xe2\x80\xaereason\r\n";
    let err = format_forge_command_failure("gh", status, stderr);
    let msg = err.to_string();
    assert!(msg.starts_with("gh failed (exit status 4): "), "{msg}");
    assert!(msg.contains("line one: \\x1b[31mfailed\\x1b[0m"), "{msg}");
    assert!(msg.contains("line two: \\xe2\\x80\\xaereason"), "{msg}");
    assert!(!msg.contains('\x1b'), "{msg}");
    assert!(!msg.contains('\n'), "{msg}");

    let empty = format_forge_command_failure("glab", status, b"   \n\t\n");
    assert_eq!(
        empty.to_string(),
        "glab failed (exit status 4): no error output"
    );

    let huge = vec![b'x'; MAX_FORGE_STDERR_BYTES + 128];
    let bounded = format_forge_command_failure("gh", status, &huge).to_string();
    assert!(bounded.ends_with("... (stderr truncated)"), "{bounded}");
    assert!(bounded.len() < MAX_FORGE_STDERR_BYTES + 128, "{bounded}");
}
