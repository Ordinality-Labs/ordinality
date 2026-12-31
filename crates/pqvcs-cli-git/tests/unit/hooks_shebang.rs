//! Bounded prefix-reading tests for Windows `#!` shebang hooks.

use std::fs;

use pqvcs_cli_git::git::binary::test_support::TestDir;
use pqvcs_cli_git::hooks::shebang::{read_shebang_line, MAX_SHEBANG_BYTES};

#[test]
fn read_shebang_line_handles_large_scripts_empty_files_and_exact_limit_lines() {
    let dir = TestDir::new("hook-shebang-prefix");

    // A hook script whose total size far exceeds MAX_SHEBANG_BYTES still succeeds
    // when its first `#!` line fits within the limit.
    let large_script = dir.path().join("large-hook");
    let mut large_body = String::from("#!/bin/sh\n");
    large_body.push_str(&"echo line\n".repeat(MAX_SHEBANG_BYTES));
    assert!(large_body.len() > MAX_SHEBANG_BYTES);
    fs::write(&large_script, large_body).unwrap();
    assert_eq!(
        read_shebang_line(&large_script, "pre-save", "hook").unwrap(),
        Some("/bin/sh".to_owned())
    );

    // Empty file returns Ok(None).
    let empty_script = dir.path().join("empty-hook");
    fs::write(&empty_script, b"").unwrap();
    assert_eq!(
        read_shebang_line(&empty_script, "pre-save", "hook").unwrap(),
        None
    );

    // Exact MAX_SHEBANG_BYTES first line followed by a newline and trailing body succeeds.
    let exact_script = dir.path().join("exact-hook");
    let prefix = "#!/usr/bin/env ";
    let arg_len = MAX_SHEBANG_BYTES - prefix.len();
    let expected_body = format!("/usr/bin/env {}", "x".repeat(arg_len));
    let exact_content = format!("#!{expected_body}\necho body\n");
    assert_eq!(exact_content.find('\n'), Some(MAX_SHEBANG_BYTES));
    fs::write(&exact_script, exact_content).unwrap();
    assert_eq!(
        read_shebang_line(&exact_script, "pre-save", "hook").unwrap(),
        Some(expected_body)
    );
}
