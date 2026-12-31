//! Regression tests for centralized non-interactive guards on [`RunContext`]
//! and source-level enforcement against raw `is_terminal()` gating outside
//! `pqvcs-cli-runtime`.

use std::fs;
use std::io::{self, BufRead, Cursor};
use std::path::{Path, PathBuf};

use pqvcs_cli_core::env::EnvGuard;
use pqvcs_cli_core::error::CliError;
use pqvcs_cli_core::keys::{AgentCredentials, AGENT_KEY_VAR, AGENT_RUN_VAR};
use pqvcs_cli_runtime::run_context::{RunContext, NON_INTERACTIVE_VAR};
use pqvcs_cli_runtime::term::Presentation;

struct PanicReader;

impl io::Read for PanicReader {
    fn read(&mut self, _buf: &mut [u8]) -> io::Result<usize> {
        panic!("must not read stdin when non-interactive");
    }
}

impl BufRead for PanicReader {
    fn fill_buf(&mut self) -> io::Result<&[u8]> {
        panic!("must not read stdin when non-interactive");
    }

    fn consume(&mut self, _amt: usize) {}
}

#[test]
fn confirm_prompt_in_enforces_json_and_non_interactive_guards_on_tty() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let base = RunContext::without_directory(Presentation::plain());
    let mut out = Vec::new();

    // --non-interactive returns NeedsYes without reading stdin even on a TTY.
    let err = base
        .clone()
        .with_non_interactive(true)
        .confirm_prompt_in(false, true, "Proceed? [y/N] ", &mut PanicReader, &mut out)
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    assert!(out.is_empty());

    // ORD_NON_INTERACTIVE=1 returns NeedsYes without reading stdin even on a TTY.
    env.set(NON_INTERACTIVE_VAR, "1");
    let err = base
        .confirm_prompt_in(false, true, "Proceed? [y/N] ", &mut PanicReader, &mut out)
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");
    env.remove(NON_INTERACTIVE_VAR);

    // Active agent run returns NeedsYes without reading stdin even on a TTY.
    let agent = base
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));
    let err = agent
        .confirm_prompt_in(false, true, "Proceed? [y/N] ", &mut PanicReader, &mut out)
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // --json returns NeedsYes without reading stdin even on a TTY.
    let err = base
        .clone()
        .with_json(true)
        .confirm_prompt_in(false, true, "Proceed? [y/N] ", &mut PanicReader, &mut out)
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // Non-TTY returns NeedsYes without reading stdin.
    let err = base
        .confirm_prompt_in(false, false, "Proceed? [y/N] ", &mut PanicReader, &mut out)
        .unwrap_err();
    assert!(matches!(err, CliError::NeedsYes), "{err:?}");

    // --yes bypasses confirmation even when non-interactive.
    assert!(base
        .clone()
        .with_non_interactive(true)
        .confirm_prompt_in(true, false, "Proceed? [y/N] ", &mut PanicReader, &mut out)
        .unwrap());

    // Normal interactive TTY prompts and parses y/yes/n.
    let mut yes_in = Cursor::new(b"yes\n".to_vec());
    assert!(base
        .confirm_prompt_in(false, true, "Proceed? [y/N] ", &mut yes_in, &mut out)
        .unwrap());
    assert_eq!(out, b"Proceed? [y/N] ");

    out.clear();
    let mut no_in = Cursor::new(b"n\n".to_vec());
    assert!(!base
        .confirm_prompt_in(false, true, "Proceed? [y/N] ", &mut no_in, &mut out)
        .unwrap());
}

#[test]
fn require_interactive_and_editor_block_non_interactive_even_with_explicit_editor() {
    let mut env = EnvGuard::new();
    env.remove(NON_INTERACTIVE_VAR);
    env.remove(AGENT_RUN_VAR);
    env.remove(AGENT_KEY_VAR);

    let base = RunContext::without_directory(Presentation::plain());
    let agent = base
        .clone()
        .with_agent_credentials(AgentCredentials::from_str_pair("00112233", "secret-key"));

    // Interactive patch gate allows TTY only when no non-interactive guard is active.
    assert!(base.require_interactive(true, "ord restore -p").is_ok());
    assert!(matches!(
        base.require_interactive(false, "ord restore -p"),
        Err(CliError::Editor(_))
    ));
    assert!(matches!(
        base.clone()
            .with_non_interactive(true)
            .require_interactive(true, "ord restore -p"),
        Err(CliError::Editor(_))
    ));
    env.set(NON_INTERACTIVE_VAR, "1");
    assert!(matches!(
        base.require_interactive(true, "ord restore -p"),
        Err(CliError::Editor(_))
    ));
    env.remove(NON_INTERACTIVE_VAR);
    assert!(matches!(
        agent.require_interactive(true, "ord restore -p"),
        Err(CliError::Editor(_))
    ));

    // Interactive editor gate allows TTY or explicit editor in interactive mode,
    // but blocks when --json or any non-interactive guard is active even if both are true.
    assert!(base
        .require_interactive_editor(true, false, "ord rebase -i")
        .is_ok());
    assert!(base
        .require_interactive_editor(false, true, "ord rebase -i")
        .is_ok());
    assert!(matches!(
        base.clone()
            .with_json(true)
            .require_interactive_editor(true, true, "ord rebase -i"),
        Err(CliError::Editor(_))
    ));
    assert!(matches!(
        base.require_interactive_editor(false, false, "ord rebase -i"),
        Err(CliError::Editor(_))
    ));
    assert!(matches!(
        base.clone()
            .with_non_interactive(true)
            .require_interactive_editor(true, true, "ord rebase -i"),
        Err(CliError::Editor(_))
    ));
    env.set(NON_INTERACTIVE_VAR, "1");
    assert!(matches!(
        base.require_interactive_editor(true, true, "ord rebase -i"),
        Err(CliError::Editor(_))
    ));
    env.remove(NON_INTERACTIVE_VAR);
    assert!(matches!(
        agent.require_interactive_editor(true, true, "ord rebase -i"),
        Err(CliError::Editor(_))
    ));
}

fn collect_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    let entries = fs::read_dir(dir).unwrap_or_else(|e| panic!("read_dir {}: {e}", dir.display()));
    for entry in entries {
        let path = entry.unwrap().path();
        if path.is_dir() {
            collect_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            out.push(path);
        }
    }
}

/// Source-level regression guardrail: every `crates/pqvcs-cli*/src` crate
/// outside `pqvcs-cli-runtime` must not call raw `.is_terminal()` or import
/// `std::io::IsTerminal` in production code, and no production file outside
/// `crates/pqvcs-cli-engine/src/commands/editor.rs` may call
/// `resolve_editor_for_repo(`.
#[test]
fn no_raw_is_terminal_in_command_or_git_crates() {
    let workspace_root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root");

    let crates_dir = workspace_root.join("crates");
    let mut guarded_crates = Vec::new();
    for entry in fs::read_dir(&crates_dir).expect("read crates/") {
        let path = entry.unwrap().path();
        if !path.is_dir() {
            continue;
        }
        let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
            continue;
        };
        if !name.starts_with("pqvcs-cli") || name == "pqvcs-cli-runtime" {
            continue;
        }
        let src_dir = path.join("src");
        if src_dir.is_dir() {
            guarded_crates.push((name.to_owned(), src_dir));
        }
    }
    guarded_crates.sort_by(|a, b| a.0.cmp(&b.0));

    let scanned_names: Vec<&str> = guarded_crates.iter().map(|(n, _)| n.as_str()).collect();
    for expected in [
        "pqvcs-cli",
        "pqvcs-cli-agent",
        "pqvcs-cli-engine",
        "pqvcs-cli-git",
        "pqvcs-cli-hosted",
        "pqvcs-cli-inspect",
        "pqvcs-cli-mutate",
        "pqvcs-cli-proof",
        "pqvcs-cli-rehearse",
    ] {
        assert!(
            scanned_names.contains(&expected),
            "expected dynamic scan to cover {expected}, found: {scanned_names:?}"
        );
    }

    let editor_impl_rel = Path::new("crates/pqvcs-cli-engine/src/commands/editor.rs");
    let mut terminal_violations = Vec::new();
    let mut editor_violations = Vec::new();
    for (_, dir) in guarded_crates {
        let mut files = Vec::new();
        collect_rs_files(&dir, &mut files);
        files.sort();
        for file in files {
            // Skip dedicated unit test source files (e.g. `tests.rs`, `*_tests.rs`, or `*/tests/*`).
            let file_name = file.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if file_name == "tests.rs"
                || file_name.ends_with("_tests.rs")
                || file.components().any(|c| c.as_os_str() == "tests")
            {
                continue;
            }
            let rel_path = file.strip_prefix(workspace_root).unwrap_or(&file);
            let content = fs::read_to_string(&file).unwrap();
            let mut in_cfg_test = false;
            for (idx, line) in content.lines().enumerate() {
                let trimmed = line.trim();
                if trimmed == "#[cfg(test)]" {
                    in_cfg_test = true;
                }
                if in_cfg_test {
                    continue;
                }
                if trimmed.starts_with("//") {
                    continue;
                }
                let code = trimmed.split("//").next().unwrap_or("");
                if code.contains(".is_terminal(") || code.contains("IsTerminal") {
                    terminal_violations.push(format!(
                        "{}:{}: {}",
                        rel_path.display(),
                        idx + 1,
                        trimmed
                    ));
                }
                if rel_path != editor_impl_rel && code.contains("resolve_editor_for_repo(") {
                    editor_violations.push(format!(
                        "{}:{}: {}",
                        rel_path.display(),
                        idx + 1,
                        trimmed
                    ));
                }
            }
        }
    }

    assert!(
        terminal_violations.is_empty(),
        "Found raw is_terminal()/IsTerminal outside pqvcs-cli-runtime (use RunContext/term helpers instead):\n{}",
        terminal_violations.join("\n")
    );
    assert!(
        editor_violations.is_empty(),
        "Found unguarded resolve_editor_for_repo() outside editor.rs (use resolve_interactive_editor_for_repo instead):\n{}",
        editor_violations.join("\n")
    );
}
