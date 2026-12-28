//! Static guardrail test ensuring CLI command crates never bypass
//! `RunContext::is_interactive` via direct `stdin` `is_terminal()` checks or
//! unguarded `resolve_editor_for_repo` calls.

use std::fs;
use std::path::{Path, PathBuf};

/// CLI command and runtime crates scanned by the interactivity lint guard.
const SCANNED_CRATES: &[&str] = &[
    "crates/pqvcs-cli/src",
    "crates/pqvcs-cli-agent/src",
    "crates/pqvcs-cli-engine/src",
    "crates/pqvcs-cli-hosted/src",
    "crates/pqvcs-cli-inspect/src",
    "crates/pqvcs-cli-mutate/src",
    "crates/pqvcs-cli-proof/src",
    "crates/pqvcs-cli-rehearse/src",
    "crates/pqvcs-cli-runtime/src",
];

/// Allowlisted helper modules permitted to inspect raw `io::stdin().is_terminal()`.
const STDIN_IS_TERMINAL_ALLOWLIST: &[&str] = &[
    "crates/pqvcs-cli-runtime/src/run_context.rs",
    "crates/pqvcs-cli-runtime/src/run_context/interactive.rs",
];

/// Allowlisted helper module permitted to call `resolve_editor_for_repo(...)` directly.
const RESOLVE_EDITOR_ALLOWLIST: &[&str] = &["crates/pqvcs-cli-engine/src/commands/editor.rs"];

#[derive(Debug, PartialEq, Eq)]
struct LintViolation {
    path: String,
    line: usize,
    rule: &'static str,
    snippet: String,
}

fn workspace_root() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .expect("crates/")
        .parent()
        .expect("workspace root")
        .to_path_buf()
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    if !dir.is_dir() {
        return;
    }
    let mut entries: Vec<_> = fs::read_dir(dir)
        .unwrap_or_else(|e| panic!("failed to read {}: {e}", dir.display()))
        .map(|entry| entry.unwrap().path())
        .collect();
    entries.sort();
    for path in entries {
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Strips `//` line comments and `/* ... */` block comments while preserving
/// line counts so reported line numbers remain exact.
fn strip_comments_preserving_lines(source: &str) -> Vec<String> {
    let bytes = source.as_bytes();
    let mut out = String::with_capacity(source.len());
    let mut i = 0;
    let mut in_block_comment = false;
    let mut in_string = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_block_comment {
            if b == b'*' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                in_block_comment = false;
                i += 2;
                continue;
            }
            if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if in_string {
            if b == b'\\' && i + 1 < bytes.len() {
                out.push(' ');
                i += 2;
                continue;
            }
            if b == b'"' {
                in_string = false;
            } else if b == b'\n' {
                out.push('\n');
            }
            i += 1;
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
            while i < bytes.len() && bytes[i] != b'\n' {
                i += 1;
            }
            continue;
        }
        if b == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'*' {
            in_block_comment = true;
            i += 2;
            continue;
        }
        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }
        out.push(b as char);
        i += 1;
    }

    out.lines().map(ToOwned::to_owned).collect()
}

fn is_direct_stdin_terminal_check(line: &str) -> bool {
    let compact: String = line.chars().filter(|c| !c.is_whitespace()).collect();
    if compact.contains("stdin().is_terminal()") || compact.contains("stdin.is_terminal()") {
        return true;
    }
    if compact.contains("is_terminal(") && compact.contains("stdin") {
        // Ignore legitimate helper calls like `ctx.stdin_is_terminal()` or
        // `ctx.stdin_is_interactive() && ctx.stdout_is_terminal()`.
        if !compact.contains("stdin_is_terminal(") && !compact.contains("stdin_is_interactive(") {
            return true;
        }
    }
    false
}

fn is_direct_resolve_editor_call(line: &str) -> bool {
    // Match `resolve_editor_for_repo(` without matching `resolve_editor_for_repo_interactive(`.
    let mut rest = line;
    while let Some(idx) = rest.find("resolve_editor_for_repo") {
        let after = &rest[idx + "resolve_editor_for_repo".len()..];
        let trimmed = after.trim_start();
        if trimmed.starts_with('(') {
            return true;
        }
        rest = after;
    }
    false
}

fn scan_source(rel_path: &str, source: &str) -> Vec<LintViolation> {
    let allow_stdin = STDIN_IS_TERMINAL_ALLOWLIST.contains(&rel_path);
    let allow_editor = RESOLVE_EDITOR_ALLOWLIST.contains(&rel_path);
    let stripped_lines = strip_comments_preserving_lines(source);
    let raw_lines: Vec<&str> = source.lines().collect();

    let mut violations = Vec::new();
    for (idx, line) in stripped_lines.iter().enumerate() {
        let trimmed = line.trim();
        // Stop scanning at inline `#[cfg(test)]` modules so unit tests remain free to test internals.
        if trimmed == "#[cfg(test)]" {
            break;
        }
        let line_no = idx + 1;
        if !allow_stdin && is_direct_stdin_terminal_check(line) {
            violations.push(LintViolation {
                path: rel_path.to_owned(),
                line: line_no,
                rule: "direct-stdin-is-terminal",
                snippet: raw_lines.get(idx).copied().unwrap_or("").trim().to_owned(),
            });
        }
        if !allow_editor && is_direct_resolve_editor_call(line) {
            violations.push(LintViolation {
                path: rel_path.to_owned(),
                line: line_no,
                rule: "unguarded-resolve-editor-for-repo",
                snippet: raw_lines.get(idx).copied().unwrap_or("").trim().to_owned(),
            });
        }
    }
    violations
}

#[test]
fn cli_commands_enforce_run_context_interactivity_and_editor_helpers() {
    let root = workspace_root();
    let mut violations = Vec::new();

    for rel_dir in SCANNED_CRATES {
        let mut files = Vec::new();
        collect_rs_files(&root.join(rel_dir), &mut files);
        for file in files {
            let rel = file
                .strip_prefix(&root)
                .unwrap()
                .to_string_lossy()
                .replace('\\', "/");
            // Skip standalone test files under src/ (e.g. `tests.rs` or `*_tests.rs`).
            if rel.ends_with("/tests.rs") || rel.ends_with("_tests.rs") {
                continue;
            }
            let content = fs::read_to_string(&file)
                .unwrap_or_else(|e| panic!("failed to read {}: {e}", file.display()));
            violations.extend(scan_source(&rel, &content));
        }
    }

    assert!(
        violations.is_empty(),
        "Found interactivity guardrail violations:\n{}",
        violations
            .iter()
            .map(|v| format!("  {}:{} [{}] {}", v.path, v.line, v.rule, v.snippet))
            .collect::<Vec<_>>()
            .join("\n")
    );
}

#[test]
fn interactivity_lint_catches_bypasses_and_allows_legitimate_terminal_checks() {
    let bad_stdin = r#"
fn cmd(ctx: &RunContext) {
    if io::stdin().is_terminal() {
        prompt();
    }
    let stdin = io::stdin();
    let tty = stdin.is_terminal();
    let tty2 = std::io::IsTerminal::is_terminal(&io::stdin());
}
"#;
    let stdin_violations = scan_source("crates/pqvcs-cli-mutate/src/commands/fake.rs", bad_stdin);
    assert_eq!(stdin_violations.len(), 3, "{stdin_violations:?}");
    assert!(stdin_violations
        .iter()
        .all(|v| v.rule == "direct-stdin-is-terminal"));

    let bad_editor = r#"
fn cmd(repo: &Repo) {
    let spec = editor::resolve_editor_for_repo(repo)?;
}
"#;
    let editor_violations = scan_source("crates/pqvcs-cli-mutate/src/commands/fake.rs", bad_editor);
    assert_eq!(editor_violations.len(), 1, "{editor_violations:?}");
    assert_eq!(
        editor_violations[0].rule,
        "unguarded-resolve-editor-for-repo"
    );

    let good_code = r#"
// Comments mentioning io::stdin().is_terminal() and resolve_editor_for_repo(&repo) are ignored.
fn cmd(repo: &Repo, ctx: &RunContext) -> Result<(), CliError> {
    let out_tty = ctx.stdout_is_terminal();
    let err_tty = ctx.stderr_is_terminal();
    let in_tty = ctx.stdin_is_terminal();
    let _ = std::io::IsTerminal::is_terminal(&std::io::stdout());
    let _ = std::io::IsTerminal::is_terminal(&std::io::stderr());
    let _spec = resolve_editor_for_repo_interactive(repo, ctx, in_tty, "ord fake")?;
    let _ = (out_tty, err_tty);
    Ok(())
}
"#;
    let clean = scan_source("crates/pqvcs-cli-mutate/src/commands/fake.rs", good_code);
    assert!(clean.is_empty(), "unexpected violations: {clean:?}");
}
